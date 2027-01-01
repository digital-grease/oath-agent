//! How a session runtime is configured.
//!
//! # Authority is configured, never inferred
//!
//! Instructions are not authority. No project file, skill, prompt, model output,
//! MCP resource, or agent message can produce a grant.
//! What a [`RuntimeConfig`] grants starts **empty**, and the only way it fills is
//! a host, a person running the CLI or a caller constructing this value, saying
//! so ([`RuntimeConfig::granting`]). A runtime built with the default authorizes
//! nothing.
//!
//! # Why the model source is a configuration value
//!
//! "No domain API may assume same-process access." A caller therefore describes
//! the model it wants rather than handing over a trait object, and the runtime
//! constructs the adapter on its own side. That is also what keeps `apps/cli`
//! free of a dependency on `oath-inference`, which does not give it.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use oath_core::capability::Capability;
use oath_core::eval::Subsystem;

use crate::budget::TurnLimits;
use crate::error::{RuntimeError, RuntimeResult};

/// The system policy a session runs under when the host names none.
///
/// **Provisional**, and short on purpose. No context fragment grants authority
/// — "Even P0 system text does not replace the Capability Broker's enforcement"
/// — so this text describes how to work, not what is permitted. What is
/// permitted is the grant set, and a model cannot read it.
pub const DEFAULT_SYSTEM_POLICY: &str = "\
You are a software engineering agent working in one workspace.

Work from what you have verified. Use `inspect.file` and `inspect.search` to \
read before you change anything, and pass the hash `inspect.file` returned to \
`patch` as `expected_hash` so a write against content you have not seen is \
refused rather than silently applied.

Record progress with `task.update`, quoting the task-state version you were \
shown. You cannot change the objective, the deliverable, or the success \
criteria: those are the task contract, and only the person who set it may \
amend it.

A tool that reports a refusal is telling you the authority is not there. Say so \
rather than trying a different route to the same effect.

Each call you make comes back with what it returned. Do not make a call again \
for a result you already have, unless what it read has changed since. Once the \
work is done, or there is nothing to do, answer the person and call no tool.";

/// Where the model behind a session comes from.
///
/// The deployments `models.toml` declares, or one named on the command line:
/// the deterministic scripted model, for development and tests, or a live
/// Anthropic deployment the operator configured. The second two are a shorthand
/// for one deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ModelSource {
    /// A deterministic scripted model, from a script in
    /// [`oath_inference::ScriptFile`] form.
    Scripted {
        /// The script, as JSON.
        script: String,
    },
    /// A live Anthropic Messages deployment.
    ///
    /// Host configuration: the operator names the model, the endpoint, the
    /// declared limits and the credential binding. Configuring it is the
    /// consent to send workspace content to that endpoint, which is why a
    /// workspace can never supply one.
    Anthropic(oath_inference::anthropic::AnthropicDeployment),
    /// The deployments `models.toml` declares in the system's and the
    /// person's configuration directories,
    /// [`RuntimeConfig::extension_directories`]'s, each with its credential
    /// bound in `credentials.toml` beside them. Never a project's: configuring
    /// a deployment is the consent to send to it. None configured, nothing is
    /// routed to.
    Configured,
    /// The deployments `models.toml` declares in another host's
    /// configuration directories, with the bindings `credentials.toml`
    /// declares beside them, and nothing else read there: no skill,
    /// integration or plugin. For an evaluation lab, which routes to a
    /// person's deployments and is given none of their extensions.
    Declared(DeclaredModels),
}

/// A person's declared deployments, as a lab routes to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredModels {
    /// The system's and the person's configuration directories; a
    /// project's is never read, as for [`ModelSource::Configured`].
    pub directories: oath_extensions::ExtensionDirectories,
    /// The one deployment the runtime may route to, when routing is held
    /// to one; every declared deployment otherwise.
    pub only: Option<String>,
}

/// Where a ChatGPT plan's accounts are renewed.
#[derive(Clone)]
pub struct PlanIssuer {
    /// The issuer's endpoints and the API's base.
    pub issuer: oath_inference::chatgpt::Issuer,
    /// How the issuer is reached; the host's HTTPS transport when `None`.
    pub transport: Option<Arc<dyn oath_inference::http::HttpTransport>>,
    /// The clock renewal reads; the host's when `None`.
    pub clock: Option<Arc<dyn oath_core::time::Clock>>,
}

impl Default for PlanIssuer {
    fn default() -> Self {
        Self {
            issuer: oath_inference::chatgpt::Issuer::openai(),
            transport: None,
            clock: None,
        }
    }
}

impl std::fmt::Debug for PlanIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanIssuer")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl PlanIssuer {
    /// The one endpoint a deployment on a plan may name.
    #[must_use]
    pub fn responses_endpoint(&self) -> String {
        format!("{}/responses", self.issuer.api)
    }
}

/// The person's toolchain as a host is told it: what `[sandbox]` declares, the
/// home its `~/` names, and where the build cache is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolchainConfig {
    /// What the configuration declares.
    pub declaration: oath_execution::sandbox::toolchain::ToolchainDeclaration,
    /// The person's home, as `$HOME` names it.
    pub home: Option<PathBuf>,
    /// The build cache's directory, `$XDG_CACHE_HOME/oath/build-cache`.
    pub cache: Option<PathBuf>,
}

impl ToolchainConfig {
    /// Judge it against `reserved`, the directories no session works in,
    /// as a host's start does
    /// ([`oath_execution::sandbox::toolchain::Toolchain::judge`]).
    #[must_use]
    pub fn judge(
        &self,
        reserved: &oath_execution::reserved::ReservedDirectories,
    ) -> oath_execution::sandbox::toolchain::Toolchain {
        oath_execution::sandbox::toolchain::Toolchain::judge(
            &self.declaration,
            self.home.as_deref(),
            reserved,
            self.cache.as_deref(),
        )
    }
}

/// What a host runs agent programs with.
#[derive(Debug, Clone)]
pub struct ProgramAgentsConfig {
    /// The person's sign-ins to them.
    pub sign_ins: oath_execution::account::SignInStore,
    /// What a program starts in its sandbox to reach this host's tools: the
    /// installed binary's hidden subcommand, which the command line names.
    pub tools: oath_execution::program_agent::tools_link::ToolsLink,
    /// The person's home, where a program's own installer puts it and their
    /// own words to it are.
    pub home: Option<PathBuf>,
    /// The host's private runtime directory, where what a run is started from
    /// and the socket its tools are reached by are made.
    pub runtime: PathBuf,
    /// How long things are waited for as one works: a host keeps the default,
    /// and a test shortens it.
    pub timing: crate::program_worker::ProgramTiming,
}

impl ProgramAgentsConfig {
    /// A host's own: its person's sign-ins in its state directory and their
    /// keyring, its tools reached through `executable`, the installed binary, and
    /// its runs started below its own folder of the runtime directory. `None`
    /// where the platform names no such directory, or no state directory.
    #[must_use]
    pub fn installed(
        executable: impl Into<oath_execution::sandbox::executable::HostExecutable>,
    ) -> Option<Self> {
        use oath_execution::program_agent::{sign_in, start, tools_link::ToolsLink};
        Some(Self {
            sign_ins: oath_execution::account::SignInStore::new(
                oath_execution::account::StateDirectory::host().ok()?,
                Arc::new(oath_execution::credential::SecretServiceKeyring::new()),
                sign_in::PROGRAM_SIGN_INS,
            ),
            tools: ToolsLink::installed(executable),
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|home| home.is_absolute()),
            runtime: start::host_folder(&start::default_root()?)?,
            timing: crate::program_worker::ProgramTiming::default(),
        })
    }
}

/// Everything a session runtime needs to be built.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// The settings it starts with, and holds from then on in one place, which every
    /// part of it reads as it acts ([`crate::held`]).
    pub held: crate::held::Held,
    /// The person's and the system's `config.toml`, where the host reads them and may be told to
    /// again. `None` for a runtime given none.
    pub config_files: Option<crate::instructions::ConfigFiles>,
    /// Every file of its person's configuration as it holds them, and what has become of each
    /// since, for its agent to be told of. `None` for a runtime given none.
    pub own_files: Option<crate::effective::Shared>,
    /// Whether the host lives on after a turn, as a daemon does: its memory curator then works beside what its sessions
    /// do next. A command that runs by itself waits for it.
    pub lives_on: bool,
    /// For how long each call of its agents' may wait for room at its provider to be served at less, where nobody waits for
    /// any: an evaluation's.
    pub can_wait: Option<std::time::Duration>,
    /// How the client's themes are read, for one that is proposed; `None` where nobody said.
    pub themes: Option<crate::other_files::ThemeReader>,
    /// The person's and the system's `harness.toml`, the same way.
    pub harness_files: Option<crate::harness::HarnessDirectories>,
    /// Which of its settings a command's flags set, which no file changes while it runs.
    pub flagged: crate::held::Flagged,
    /// The directory the workspace view is rooted at.
    pub workspace_root: PathBuf,
    /// Where the model comes from.
    pub model: ModelSource,
    /// The P0 policy fragment.
    pub system_policy: String,
    /// What a turn this runtime's own `prompt` and `resume` admit declares:
    /// interactive by default, the host being its person's process; a host
    /// that runs turns no person watches, a headless command or an
    /// evaluation, says so ([`RuntimeConfig::with_intent`]). A client's
    /// request declares its own through
    /// [`crate::session::SessionRuntime::prompt_declaring`].
    pub intent: oath_core::session::TurnIntent,
    /// The floor of free space on the disk holding the store, below which
    /// a new turn is refused and a running one ends at its next iteration: the
    /// host's by default, read by `statvfs`.
    pub disk_floor: crate::disk::DiskFloor,
    /// Where policy rules are read.
    ///
    /// None by default, so a runtime built for a test or an embedding reads
    /// nothing from the machine it runs on; the hosts that serve a person ask
    /// for [`crate::policy_files::PolicyDirectories::host`].
    pub policy_directories: crate::policy_files::PolicyDirectories,
    /// Where skills, integrations and credential bindings are read. None by
    /// default, for the same reason as the policy directories.
    pub extension_directories: oath_extensions::ExtensionDirectories,
    /// Where the managed Python runtime is provisioned, the host's data
    /// directory. `None` for a runtime that runs no Python: a `python.execute`
    /// then fails, saying so.
    pub python_data_dir: Option<PathBuf>,
    /// The sites its person signed in to for their agents. `None` for a runtime given none.
    pub sites: Option<crate::browsers::Sites>,
    /// Where workspace views are made, the host's state directory. `None` for a
    /// runtime that makes none: an agent then cannot delegate, since a child
    /// works in a snapshot view.
    pub state_dir: Option<PathBuf>,
    /// Paths of the host's own no session may work in, above or within,
    /// beside its data and configuration, each with what it is: a daemon's
    /// runtime directory and client socket, which a sandbox given the
    /// folder that holds them could connect to as the person, and the state
    /// directory its accounts are.
    pub reserved_paths: Vec<(PathBuf, String)>,
    /// What a client of this host's runs for its person outside every sandbox,
    /// beside what the host itself does: each a program and its arguments, with
    /// what it is run for. No session works in a folder that holds one, where its
    /// agent could write what then runs as the person.
    pub reserved_commands: Vec<(Vec<String>, String)>,
    /// The person's signed-in ChatGPT accounts, which a deployment on a
    /// plan is served. `None` for a runtime given none: such a deployment then
    /// refuses the runtime, naming its account.
    pub accounts: Option<oath_execution::account::AccountStore>,
    /// The person's MCP sessions, which an integration whose binding is
    /// `OAUTH` is reached. `None` reads the host's own when such a binding is
    /// first met.
    pub mcp_sessions: Option<crate::mcp_sign_in::McpSessions>,
    /// What a deployment with no key is given access by; the host's own where
    /// one is configured and this is `None`.
    pub cloud_identities: Option<crate::cloud_identity::CloudIdentities>,
    /// What agent programs are run with. `None`, as in a library's tests: a
    /// task is then given to none, saying so.
    pub program_agents: Option<ProgramAgentsConfig>,
    /// Where a ChatGPT plan's accounts are renewed, and the one endpoint
    /// a plan deployment may name: OpenAI's, unless a test points it at a
    /// fake.
    pub plan_issuer: PlanIssuer,
    /// The forwarder a process granted `network.connect` runs inside its
    /// sandbox, for its egress gateway: the installed binary's hidden
    /// subcommand, which the command line names. `None`, as in a library's
    /// tests, which have no installed binary: the host then runs no gateway,
    /// and such a process is refused its sandbox.
    pub egress_forwarder: Option<oath_execution::egress::forwarder::Forwarder>,
    /// What reads a file from outside, the installed binary, and the folder each is
    /// copied below to be read. `None`, as in a library's tests, which have no
    /// installed binary: the host then looks at pictures alone.
    pub file_reader: Option<(oath_execution::sandbox::executable::HostExecutable, PathBuf)>,
    /// The host's state directory, where the egress gateway's certificate
    /// authority is kept, for a process holding a stand-in. `None`, as in a
    /// library's tests: the host then keeps no authority, and a process holding
    /// a stand-in is refused its sandbox.
    pub egress_authority: Option<PathBuf>,
    /// Where the egress gateways' sockets are made: `None`, the host's
    /// runtime directory, `$XDG_RUNTIME_DIR/oath/egress`; a directory of its
    /// own for a test, so nothing it runs leaves a socket among the host's.
    pub egress_root: Option<PathBuf>,
    /// What the egress gateways ask for names and dial through, in place of the
    /// system's: a test's own.
    #[cfg(feature = "egress-test-seam")]
    pub(crate) egress_seam: Option<(
        std::sync::Arc<dyn oath_execution::egress::resolve::Resolver>,
        std::sync::Arc<dyn oath_execution::egress::resolve::Connector>,
    )>,
    /// The step a sandbox runs before its command to apply Landlock's
    /// restriction on named sockets, where the kernel offers it: the
    /// installed binary's hidden subcommand, which the command line names.
    /// `None`, as in a library's tests: a sandbox is then not restricted, and
    /// its spec names no `landlock?` on a kernel that offers it, and
    /// `UNAVAILABLE` on one that does not.
    pub landlock_step: Option<oath_execution::sandbox::landlock::Step>,
    /// What the kernel is taken to offer, in place of the host's own probe
    /// at its start: a test's, to show a kernel without Landlock's
    /// restriction. `None`, as every host has it: the kernel is asked.
    pub landlock_probe: Option<oath_execution::sandbox::landlock::Probe>,
    /// The person's toolchain in the sandbox, `[sandbox]` as the system's
    /// and the person's `config.toml` declare it, with the home its `~/`
    /// names and where the build cache is: judged at the host's start and bound
    /// into each sandbox that runs a command or a kernel. `None`: a sandbox is
    /// as before.
    pub toolchain: Option<ToolchainConfig>,
    /// The same whatever it declares, with the home and the cache one declared later is judged by.
    toolchain_of: Option<ToolchainConfig>,
    /// The person's toolchain already judged, shared with whoever judged it,
    /// over [`Self::toolchain`]: an evaluation lab's, judged once for every
    /// run it makes, so each folder is walked once a lab and not once a run.
    pub judged_toolchain: Option<Arc<oath_execution::sandbox::toolchain::Toolchain>>,
    /// Where memory's vectors come from, if anywhere. `None`: recall runs its
    /// exact and full-text channels only.
    pub embedding: Option<EmbeddingConfig>,
    /// The model that curates memory, if named on the command line: a
    /// deployment for `MEMORY_EXTRACTION` and `MEMORY_CONSOLIDATION`, separate
    /// from the agent's. `None`: the deployments [`ModelSource::Configured`]
    /// declares for a memory workload curate, and with none, the rules curate
    /// alone and an inference stays shadow.
    pub curator: Option<ModelSource>,
    /// The one deployment of the host's `models.toml` that curates memory,
    /// `config.toml`'s `memory.curator`: it must declare a memory workload, and with it
    /// named no other deployment serves one. [`Self::curator`], the flags', overrides
    /// it. `None`: every deployment declaring a memory workload curates, as before.
    pub curator_deployment: Option<String>,
    /// Where agent profiles are read. None by default, so a runtime built for a
    /// test or an embedding has the built-in profiles alone; the hosts that
    /// serve a person ask for [`crate::profiles::ProfileDirectories::host`].
    pub profile_directories: crate::profiles::ProfileDirectories,
    /// Profiles an evaluation variant tries for one lab's runs, over the
    /// rest. Empty, and set only by a lab.
    pub profile_overrides: Vec<oath_core::agent::ProfileDefinition>,
    /// The profile a session's root is made from: the person's `root`, or
    /// the host's eval agent's in its mining lab.
    pub(crate) root_profile: String,
    /// Whether a model curates memory where a deployment serves a memory
    /// workload: true but in a live evaluation lab, whose curator's calls
    /// fall outside any turn and so outside the bound a case's cost is held.
    /// The rules curate there alone.
    pub(crate) model_curator: bool,
    /// Whether a person may be asked for an approval a call from an
    /// execution's code needs, the call waiting inside its execution for
    /// the answer: true but in an evaluation lab, which has no person, and
    /// where such a call raises `approval_required` at once.
    pub(crate) asks_a_person: bool,
    /// What mining found, for the eval agent's `history.mine`; set only by
    /// the host's mining lab.
    pub(crate) mining: Option<std::sync::Arc<crate::eval::mining::MiningSource>>,
    /// The subsystems switched off. Empty, and set only by an evaluation lab:
    /// no configuration file names a switch, so a host serving a person always
    /// runs the whole harness.
    pub ablation: BTreeSet<Subsystem>,
}

/// An embedding source, as the person configures it: at most one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbeddingConfig {
    /// An OpenAI-compatible embeddings endpoint, local or hosted.
    Endpoint {
        /// The full URL of its embeddings route.
        url: String,
        /// The model it serves, by the name it knows it by.
        model: String,
        /// The vectors' length, as the operator declares it.
        dimensions: u32,
        /// Its key, if it needs one, resolved by the host at each call.
        credential: Option<oath_inference::credential::CredentialBinding>,
        /// Whether it is on this host's network, and is reached there alone.
        local_network: bool,
    },
    /// The pinned local model, installed in `dir` by
    /// `oath memory install-embedder`.
    Local {
        /// Where its files are.
        dir: PathBuf,
    },
}

impl EmbeddingConfig {
    /// The source `setting`, `[memory] embedding`, names, a local model installed under `data`.
    ///
    /// # Errors
    ///
    /// Where that model is not installed.
    pub fn named(
        setting: &crate::settings::EmbeddingKey,
        data: &std::path::Path,
    ) -> RuntimeResult<Self> {
        use crate::settings::EmbeddingKey;
        Ok(match setting {
            EmbeddingKey::Local { .. } => Self::Local {
                dir: crate::embedding::local_model_installed(data).ok_or_else(|| {
                    RuntimeError::Configuration(
                        "the local embedding model is not installed; run `oath memory \
                         install-embedder`"
                            .to_owned(),
                    )
                })?,
            },
            EmbeddingKey::Endpoint {
                endpoint,
                model,
                dimensions,
                credential,
                local_network,
            } => Self::Endpoint {
                local_network: *local_network,
                url: endpoint.clone(),
                model: model.clone(),
                dimensions: *dimensions,
                credential: credential.as_ref().map(|name| {
                    oath_inference::credential::CredentialBinding::for_provider(
                        oath_core::ids::CredentialBindingId::generate(),
                        name.clone(),
                        "embeddings",
                        None,
                    )
                }),
            },
        })
    }

    /// Whether what it is given goes no further than this computer or this host's network.
    #[must_use]
    pub fn stays_near(&self) -> bool {
        match self {
            Self::Local { .. } => true,
            Self::Endpoint {
                url, local_network, ..
            } => *local_network || oath_inference::http::is_this_machine(url),
        }
    }
}

impl RuntimeConfig {
    /// A configuration that authorizes nothing.
    ///
    /// # Errors
    ///
    /// Never fails today; the signature leaves room for validation that a
    /// configured value can actually be honoured.
    pub fn new(workspace_root: impl Into<PathBuf>, model: ModelSource) -> Self {
        Self {
            held: crate::held::Held::default(),
            config_files: None,
            own_files: None,
            lives_on: false,
            can_wait: None,
            themes: None,
            harness_files: None,
            flagged: crate::held::Flagged::default(),
            workspace_root: workspace_root.into(),
            model,
            system_policy: DEFAULT_SYSTEM_POLICY.to_owned(),
            intent: oath_core::session::TurnIntent::Interactive,
            disk_floor: crate::disk::DiskFloor::host(),
            policy_directories: crate::policy_files::PolicyDirectories::none(),
            extension_directories: oath_extensions::ExtensionDirectories::none(),
            python_data_dir: None,
            sites: None,
            state_dir: None,
            reserved_paths: Vec::new(),
            reserved_commands: Vec::new(),
            accounts: None,
            mcp_sessions: None,
            cloud_identities: None,
            plan_issuer: PlanIssuer::default(),
            egress_forwarder: None,
            file_reader: None,
            egress_authority: None,
            egress_root: None,
            #[cfg(feature = "egress-test-seam")]
            egress_seam: None,
            program_agents: None,
            landlock_step: None,
            landlock_probe: None,
            toolchain: None,
            toolchain_of: None,
            judged_toolchain: None,
            embedding: None,
            curator: None,
            curator_deployment: None,
            ablation: BTreeSet::new(),
            profile_directories: crate::profiles::ProfileDirectories::none(),
            profile_overrides: Vec::new(),
            root_profile: crate::profiles::ROOT.to_owned(),
            model_curator: true,
            asks_a_person: true,
            mining: None,
        }
    }

    /// A host with no person to ask, an evaluation lab's: a call from an
    /// execution's code that needs an approval raises `approval_required` at
    /// once rather than waiting for an answer no one would give, and one that
    /// needs its person's sign-in raises `sign_in_required`. Public so that a
    /// host embedding the runtime with no person behind it says so, as the lab
    /// does.
    #[must_use]
    pub const fn without_a_person(mut self) -> Self {
        self.asks_a_person = false;
        self
    }

    /// The configuration of the host's proposer: its session's root made from
    /// `proposer@1`, granted `filesystem.read` over its own folder and nothing
    /// else, so it reaches no network, runs no process, remembers nothing and
    /// never delegates.
    #[must_use]
    pub(crate) fn for_proposer(mut self) -> Self {
        self.root_profile = crate::profiles::PROPOSER.to_owned();
        self.holding(|held| {
            held.granted = vec![
                "filesystem.read"
                    .parse()
                    .expect("filesystem.read is a capability"),
            ];
        })
        .ablating([
            Subsystem::Memory,
            Subsystem::Subagents,
            Subsystem::Python,
            Subsystem::SemanticRetrieval,
        ])
    }

    /// The configuration of the host's eval agent: its session's root made from
    /// `evaluator@1`, granted `history.mine` over `source` and nothing else,
    /// never delegating. Only the host's mining lab makes one;
    /// [`Self::granting`] refuses `history.mine` to anyone.
    #[must_use]
    pub(crate) fn for_eval_agent(
        mut self,
        source: std::sync::Arc<crate::eval::mining::MiningSource>,
    ) -> Self {
        self.root_profile = crate::profiles::EVALUATOR.to_owned();
        self.mining = Some(source);
        self.holding(|held| {
            held.granted = vec![oath_execution::capability::history::mine_capability()];
        })
        .ablating([
            Subsystem::Memory,
            Subsystem::Subagents,
            Subsystem::Python,
            Subsystem::SemanticRetrieval,
        ])
    }

    /// Curate memory by the rules alone, asking no model, as a live
    /// evaluation lab does.
    #[must_use]
    pub const fn without_model_curator(mut self) -> Self {
        self.model_curator = false;
        self
    }

    /// Run under `policy`.
    #[must_use]
    pub fn with_harness(self, policy: oath_core::harness::HarnessPolicy) -> Self {
        self.holding(|held| held.harness = policy)
    }

    /// Run under the policy the `harness.toml` files in `files` give, which say `policy` now, and
    /// by what they say then whenever the host is told to read its person's files again.
    #[must_use]
    pub fn with_harness_files(
        mut self,
        files: crate::harness::HarnessDirectories,
        policy: oath_core::harness::HarnessPolicy,
    ) -> Self {
        self.harness_files = Some(files);
        self.with_harness(policy)
    }

    /// Read the instruction files `names` gives: `AGENTS.md` and the
    /// compatible names a person or the system configured.
    #[must_use]
    pub fn with_instruction_names(self, names: crate::instructions::InstructionNames) -> Self {
        self.holding(|held| held.instruction_names = names)
    }

    /// Take restore points as `settings` say: what a host serving a person
    /// asks, from `[undo]`; a test asks with smaller bounds.
    #[must_use]
    pub fn with_undo(self, settings: crate::restore_points::UndoSettings) -> Self {
        self.holding(|held| held.undo = Some(settings))
    }

    /// Read agent profiles from `directories`.
    #[must_use]
    pub fn with_profile_directories(
        mut self,
        directories: crate::profiles::ProfileDirectories,
    ) -> Self {
        self.profile_directories = directories;
        self
    }

    /// Try `overrides` over the profiles otherwise in effect, for an
    /// evaluation lab's runs.
    #[must_use]
    pub fn with_profile_overrides(
        mut self,
        overrides: Vec<oath_core::agent::ProfileDefinition>,
    ) -> Self {
        self.profile_overrides = overrides;
        self
    }

    /// Switch `subsystems` off, for an evaluation lab's run.
    #[must_use]
    pub fn ablating(mut self, subsystems: impl IntoIterator<Item = Subsystem>) -> Self {
        self.ablation.extend(subsystems);
        self
    }

    /// Whether `subsystem` is switched on: every one is, unless a lab
    /// switched it off.
    #[must_use]
    pub fn runs(&self, subsystem: Subsystem) -> bool {
        !self.ablation.contains(&subsystem)
    }

    /// Renew a plan's accounts at `issuer`, which also fixes the one
    /// endpoint a plan deployment may name: OpenAI's unless a test's.
    #[must_use]
    pub fn with_plan_issuer(mut self, issuer: PlanIssuer) -> Self {
        self.plan_issuer = issuer;
        self
    }

    /// Serve deployments on a plan with the accounts in `store`, and keep
    /// every session out of the state directory that holds them.
    #[must_use]
    pub fn with_accounts(mut self, store: oath_execution::account::AccountStore) -> Self {
        self.reserved_paths.push((
            store.state().root().to_owned(),
            "the host's state directory".to_owned(),
        ));
        self.accounts = Some(store);
        self
    }

    /// Reach integrations whose binding is `OAUTH` with the sessions in
    /// `sessions`, and keep every session out of the state directory that
    /// holds them.
    #[must_use]
    pub fn with_mcp_sessions(mut self, sessions: crate::mcp_sign_in::McpSessions) -> Self {
        self.reserved_paths.push((
            sessions.store().state().root().to_owned(),
            "the host's state directory".to_owned(),
        ));
        self.mcp_sessions = Some(sessions);
        self
    }

    /// Serve deployments with no key with the access `identities` is given,
    /// and keep every session out of the state directory that holds it.
    #[must_use]
    pub fn with_cloud_identities(
        mut self,
        identities: crate::cloud_identity::CloudIdentities,
    ) -> Self {
        self.reserved_paths.push((
            identities.store().state().root().to_owned(),
            "the host's state directory".to_owned(),
        ));
        self.cloud_identities = Some(identities);
        self
    }

    /// Keep every session out of `path`, any folder that holds it and any
    /// within it; `what` says what it is, for a refusal a person reads.
    #[must_use]
    pub fn reserving(mut self, path: impl Into<PathBuf>, what: impl Into<String>) -> Self {
        self.reserved_paths.push((path.into(), what.into()));
        self
    }

    /// Keep every session out of a folder that holds what `command` runs, its
    /// program and the files it is given; `what` says what it is run for.
    #[must_use]
    pub fn reserving_command(mut self, command: Vec<String>, what: impl Into<String>) -> Self {
        self.reserved_commands.push((command, what.into()));
        self
    }

    /// Read files from outside with `executable`, the installed binary, each in a
    /// sandbox of its own and copied into a folder below `room` first.
    #[must_use]
    pub fn with_file_reader(
        mut self,
        executable: impl Into<oath_execution::sandbox::executable::HostExecutable>,
        room: impl Into<PathBuf>,
    ) -> Self {
        self.file_reader = Some((executable.into(), room.into()));
        self
    }

    /// Run an egress gateway for each process granted `network.connect`,
    /// its sandbox starting `forwarder`.
    #[must_use]
    pub fn with_egress_forwarder(
        mut self,
        forwarder: oath_execution::egress::forwarder::Forwarder,
    ) -> Self {
        self.egress_forwarder = Some(forwarder);
        self
    }

    /// Keep the egress gateway's certificate authority in the state
    /// directory `state`, for the processes that hold a stand-in.
    #[must_use]
    pub fn with_egress_authority(mut self, state: impl Into<PathBuf>) -> Self {
        self.egress_authority = Some(state.into());
        self
    }

    /// Hold turns to `floor` rather than the host's: a test's stand-in for
    /// a disk it cannot fill.
    #[must_use]
    pub fn with_disk_floor(mut self, floor: crate::disk::DiskFloor) -> Self {
        self.disk_floor = floor;
        self
    }

    /// Give tasks to agent programs, run with `programs`.
    #[must_use]
    pub fn with_program_agents(mut self, programs: ProgramAgentsConfig) -> Self {
        self.program_agents = Some(programs);
        self
    }

    /// Make the egress gateways' sockets under `root` rather than the
    /// host's runtime directory: a test's own directory.
    #[must_use]
    pub fn with_egress_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.egress_root = Some(root.into());
        self
    }

    /// Have the egress gateways ask `resolver` for names and dial through `connector`: a
    /// test's server in the web's place, the address policy unchanged.
    #[cfg(feature = "egress-test-seam")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_egress_seam(
        mut self,
        resolver: std::sync::Arc<dyn oath_execution::egress::resolve::Resolver>,
        connector: std::sync::Arc<dyn oath_execution::egress::resolve::Connector>,
    ) -> Self {
        self.egress_seam = Some((resolver, connector));
        self
    }

    /// Apply Landlock's restriction on named sockets in every sandbox through
    /// `step`, where the kernel offers it.
    #[must_use]
    pub fn with_landlock_step(mut self, step: oath_execution::sandbox::landlock::Step) -> Self {
        self.landlock_step = Some(step);
        self
    }

    /// Bind the person's toolchain, `toolchain`, into each sandbox that
    /// runs a command or a kernel. One declaring nothing changes nothing.
    #[must_use]
    pub fn with_toolchain(mut self, toolchain: ToolchainConfig) -> Self {
        self.toolchain_of = Some(toolchain.clone());
        self.toolchain = (!toolchain.declaration.is_empty()).then_some(toolchain);
        self
    }

    /// Bind `toolchain`, judged already, into each sandbox that runs a
    /// command or a kernel, in place of judging [`Self::toolchain`] at the
    /// start: its kept walks are shared with whoever else holds it.
    #[must_use]
    pub fn with_judged_toolchain(
        mut self,
        toolchain: Arc<oath_execution::sandbox::toolchain::Toolchain>,
    ) -> Self {
        self.judged_toolchain = Some(toolchain);
        self
    }

    /// Take the kernel to offer what `probe` says rather than ask it: a
    /// test's, for a kernel without the restriction.
    #[must_use]
    pub const fn with_landlock_probe(
        mut self,
        probe: oath_execution::sandbox::landlock::Probe,
    ) -> Self {
        self.landlock_probe = Some(probe);
        self
    }

    /// Say that nobody waits for what its agents do: each call is served at less where its provider
    /// has room for it, and waits for that a quarter of an hour at the most.
    ///
    /// **Provisional**, the quarter: what Google aims to answer such a call within.
    #[must_use]
    pub const fn waited_for_by_nobody(mut self) -> Self {
        self.can_wait = Some(std::time::Duration::from_secs(15 * 60));
        self
    }

    /// Curate memory with `model` as well as the rules.
    #[must_use]
    pub fn with_curator(mut self, model: ModelSource) -> Self {
        self.curator = Some(model);
        self
    }

    /// Curate memory with the deployment `name` of the host's `models.toml`
    /// alone, `memory.curator`.
    #[must_use]
    pub fn with_curator_deployment(mut self, name: impl Into<String>) -> Self {
        self.curator_deployment = Some(name.into());
        self
    }

    /// Wait as `timing` says before retrying a failed route.
    #[must_use]
    pub fn with_retry_timing(self, timing: oath_inference::chain::RetryTiming) -> Self {
        self.holding(|held| held.retry_timing = timing)
    }

    /// Have a turn wait no longer than `longest` in all for a provider's limit,
    /// where a person set one: `[turn] max_waiting_minutes`.
    #[must_use]
    pub fn with_longest_wait(self, longest: Option<std::time::Duration>) -> Self {
        self.holding(|held| {
            if longest.is_some() {
                held.retry_timing.patience = longest;
            }
        })
    }

    /// Embed memory with `source`.
    #[must_use]
    pub fn with_embedding(mut self, source: EmbeddingConfig) -> Self {
        self.embedding = Some(source);
        self
    }

    /// Make workspace views under `state_dir`, so an agent can delegate.
    #[must_use]
    pub fn with_state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }

    /// Run Python, with the managed runtime provisioned under `data_dir`.
    #[must_use]
    pub fn with_python(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.python_data_dir = Some(data_dir.into());
        self
    }

    /// Keep the host's kernels within `bounds`, `[python]`'s.
    #[must_use]
    pub fn with_kernel_bounds(self, bounds: crate::kernels::KernelBounds) -> Self {
        self.holding(|held| held.kernels = bounds)
    }

    /// Notify the person as `notify`, `[notify]`'s, says.
    #[must_use]
    pub fn with_notify(self, notify: crate::settings::NotifySettings) -> Self {
        self.holding(|held| held.notify = notify)
    }

    /// Let agents' browsers be signed in as their person at `sites`, each at their word.
    #[must_use]
    pub fn with_sites(mut self, sites: crate::browsers::Sites) -> Self {
        self.sites = Some(sites);
        self
    }

    /// Run agents' browsers as `browser`, `[browser]`'s, says.
    #[must_use]
    pub fn with_browser(self, browser: crate::browsers::BrowserSettings) -> Self {
        self.holding(|held| held.browser = browser)
    }

    /// Have the web searched as `search`, `[search]`'s, says.
    #[must_use]
    pub fn with_search(self, search: crate::settings::SearchSettings) -> Self {
        self.holding(|held| held.search = search)
    }

    /// Require of a pass the checks `required` names for its folder before
    /// a standing answer publishes it, `[verify]`'s.
    #[must_use]
    pub fn with_required_checks(self, required: crate::required_checks::VerifySettings) -> Self {
        self.holding(|held| held.required_checks = required)
    }

    /// Read policy rules from `directories` when the runtime is built.
    #[must_use]
    pub fn with_policy_directories(
        mut self,
        directories: crate::policy_files::PolicyDirectories,
    ) -> Self {
        self.policy_directories = directories;
        self
    }

    /// Read skills, integrations and credential bindings from `directories`
    /// when the runtime is built.
    #[must_use]
    pub fn with_extension_directories(
        mut self,
        directories: oath_extensions::ExtensionDirectories,
    ) -> Self {
        self.extension_directories = directories;
        self
    }

    /// Grant `capabilities`, named as `namespace.action`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Configuration`] if a name is not in the locked
    /// namespace vocabulary, so `git.commit` refuses to start rather than
    /// quietly granting nothing.
    ///
    /// An unrecognised *action* within a valid namespace is accepted, because
    /// capability granularity may evolve and this build has no register of every
    /// action a future subsystem might name. Such a grant authorizes nothing,
    /// since nothing requests it, so the failure mode is a session that cannot
    /// do a thing rather than one that can do too much.
    ///
    /// [`HOST_ONLY_CAPABILITIES`] are refused: they are the host's to give,
    /// to its own agents, and no person or file grants them.
    pub fn granting<I, S>(self, capabilities: I) -> RuntimeResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let capabilities = capabilities_of(capabilities)?;
        Ok(self.holding(|held| {
            for capability in capabilities {
                if !held.granted.contains(&capability) {
                    held.granted.push(capability);
                }
            }
        }))
    }

    /// Replace the system policy fragment.
    #[must_use]
    pub fn with_system_policy(mut self, policy: impl Into<String>) -> Self {
        self.system_policy = policy.into();
        self
    }

    /// Replace the per-turn limits, an interactive turn's and an unattended
    /// one's alike: an embedding or an evaluation that sets its limits sets
    /// what every turn it runs is bounded by.
    #[must_use]
    pub fn with_limits(self, limits: TurnLimits) -> Self {
        self.holding(|held| {
            held.limits = limits;
            held.unattended_limits = limits;
            held.limits_from_settings = false;
        })
    }

    /// Replace the limits of a turn no person is known to watch with a
    /// person's `[turn.unattended]` and `[turn]` both
    /// ([`crate::settings::TurnSettings::unattended_limits`]), after
    /// [`RuntimeConfig::with_turn_settings`].
    #[must_use]
    pub fn with_unattended_turn_settings(self, limits: TurnLimits) -> Self {
        self.holding(|held| held.unattended_limits = limits)
    }

    /// Admit the turns this runtime's own `prompt` and `resume` start as
    /// `intent` declares.
    #[must_use]
    pub const fn with_intent(mut self, intent: oath_core::session::TurnIntent) -> Self {
        self.intent = intent;
        self
    }

    /// Follow the system's and the person's `config.toml` in `files`, which say `loaded`: what
    /// each gives is held from the start, and again whenever the host is told to read them.
    ///
    /// # Errors
    ///
    /// For a setting that names what is not there.
    pub fn with_config_files(
        mut self,
        files: crate::instructions::ConfigFiles,
        loaded: &crate::instructions::Loaded,
    ) -> RuntimeResult<Self> {
        self.config_files = Some(files);
        self.following(loaded)
    }

    /// The same configuration by what `loaded` says now, but for what a flag set.
    pub(crate) fn following(mut self, loaded: &crate::instructions::Loaded) -> RuntimeResult<Self> {
        let mut result = Ok(());
        self.held = self
            .held
            .apart(|held| result = held.follow(loaded, self.flagged));
        result?;
        // The one deployment that curates, `[memory] curator`, unless a curator's flag names
        // one of its own.
        self.curator_deployment
            .clone_from(&loaded.settings.memory.curator);
        if !self.flagged.embedding {
            self.embedding = match (&loaded.settings.memory.embedding, &self.state_dir) {
                (Some(setting), Some(data)) => Some(EmbeddingConfig::named(setting, data)?),
                _ => None,
            };
        }
        if let Some(toolchain) = &mut self.toolchain_of {
            toolchain.declaration = loaded.settings.sandbox.declaration();
            self.toolchain = (!toolchain.declaration.is_empty()).then(|| toolchain.clone());
        }
        self.reserved_commands = loaded
            .settings
            .shell
            .open
            .iter()
            .map(|open| {
                (
                    open.clone(),
                    "what the shell runs for `[shell] open`".to_owned(),
                )
            })
            .collect();
        Ok(self)
    }

    /// The limits a root turn admitted as `intent` runs within.
    #[must_use]
    pub fn limits_for(&self, intent: oath_core::session::TurnIntent) -> TurnLimits {
        self.held.now().limits_for(intent)
    }

    /// The same configuration, `change` made in what it starts with; no other host's,
    /// made from the same one, is changed by it.
    fn holding(mut self, change: impl FnOnce(&mut crate::held::Holding)) -> Self {
        self.held = self.held.apart(change);
        self
    }

    /// Replace the per-turn limits with a person's `[turn]`
    /// ([`crate::settings::TurnSettings::limits`]): as
    /// [`RuntimeConfig::with_limits`], and a root turn stopped at one of them
    /// says which key raises it.
    #[must_use]
    pub fn with_turn_settings(self, limits: TurnLimits) -> Self {
        self.holding(|held| {
            held.limits = limits;
            held.limits_from_settings = true;
        })
    }

    /// Prefer `level` for every session's turns that sets none of its own:
    /// a person's `[turn] reasoning` ([`crate::settings::TurnSettings`]),
    /// met by the nearest level a deployment offers where it lacks it.
    #[must_use]
    pub fn with_reasoning(self, level: oath_core::inference::ReasoningIntensity) -> Self {
        self.holding(|held| held.reasoning = Some(level))
    }
}

/// The capabilities `names` name, each once.
///
/// # Errors
///
/// For a name that is none, or one only the host grants.
pub fn capabilities_of<I, S>(names: I) -> RuntimeResult<Vec<Capability>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = Vec::new();
    for name in names {
        let name = name.as_ref();
        let capability: Capability = name.parse().map_err(|e| {
            RuntimeError::Configuration(format!("`{name}` is not a capability: {e}"))
        })?;
        if HOST_ONLY_CAPABILITIES.contains(&capability.to_string().as_str()) {
            return Err(RuntimeError::Configuration(format!(
                "`{name}` is granted only by the host, to its eval agent"
            )));
        }
        if !out.contains(&capability) {
            out.push(capability);
        }
    }
    Ok(out)
}

/// Capabilities only the host grants, to an agent of its own: `history.mine`,
/// the eval agent's reading of every session's metadata. Never in
/// [`tool_capabilities`], never delegable, and refused by
/// [`RuntimeConfig::granting`].
pub const HOST_ONLY_CAPABILITIES: &[&str] = &["history.mine"];

/// The capabilities the direct tools can use.
///
/// Offered as a named set so a host granting "what the tools need" does not have
/// to reverse-engineer it from the tool implementations, and so that a reader
/// can see the whole of what a fully enabled session may do in one place.
///
/// This is **not** a default. Nothing grants it unless a host asks.
#[must_use]
pub fn tool_capabilities() -> Vec<&'static str> {
    vec![
        "filesystem.read",
        "filesystem.create",
        "filesystem.write",
        "filesystem.delete",
        "filesystem.rename",
        "process.exec",
        "process.spawn_background",
        "process.signal",
        "artifact.read",
        "memory.read",
        "memory.propose",
        // The agent's own working memory.
        "memory.note",
        "history.read",
        // What oath is and how it is set up here, for what its person asks.
        "settings.read",
        // Pages: what an agent serves itself, and sites each asked about.
        "browser.read",
        "browser.act",
        // Delegating to, joining and cancelling a child agent.
        "agents.spawn",
        "agents.cancel",
        // A message between a parent and one of its own children.
        "agents.message",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> RuntimeConfig {
        RuntimeConfig::new(
            "/tmp",
            ModelSource::Scripted {
                script: "{\"turns\":[]}".into(),
            },
        )
    }

    // An interactive turn runs within the host's limits and an unattended one
    // within the unattended limits, `TurnLimits::unattended` unless the host
    // says otherwise; a host's own prompts are interactive unless it declares.
    #[test]
    fn each_intent_is_bounded_by_its_own_limits_and_a_hosts_prompts_are_interactive_by_default() {
        let config = config();
        assert_eq!(config.intent, oath_core::session::TurnIntent::Interactive);
        assert_eq!(
            config.limits_for(oath_core::session::TurnIntent::Interactive),
            TurnLimits::default()
        );
        assert_eq!(
            config.limits_for(oath_core::session::TurnIntent::Unattended),
            TurnLimits::unattended()
        );
        let declared = config.with_intent(oath_core::session::TurnIntent::Unattended);
        assert_eq!(declared.intent, oath_core::session::TurnIntent::Unattended);
    }

    // An embedding or an evaluation that sets its limits sets what every turn
    // it runs is bounded by, whatever the turn's intent: an evaluation's
    // case budget binds its unattended turns.
    #[test]
    fn limits_an_embedding_sets_bound_both_intents() {
        let one = TurnLimits {
            resources: oath_core::budget::ResourceLimits {
                max_calls: Some(1),
                ..Default::default()
            },
            ..TurnLimits::default()
        };
        let config = config().with_limits(one);
        for intent in [
            oath_core::session::TurnIntent::Interactive,
            oath_core::session::TurnIntent::Unattended,
        ] {
            assert_eq!(config.limits_for(intent), one, "{intent:?}");
        }
    }

    #[test]
    fn a_new_configuration_grants_nothing() {
        // As a value rather than as a convention: the thing you get without
        // asking authorizes nothing.
        assert!(config().held.now().granted.is_empty());
    }

    #[test]
    fn a_misspelt_capability_refuses_to_start() {
        // A typo that silently granted nothing would look like a broken tool
        // rather than a broken configuration.
        let error = config()
            .granting(["filesystem.reed", "git.commit"])
            .unwrap_err();
        assert!(matches!(error, RuntimeError::Configuration(_)));

        let git = config().granting(["git.commit"]).unwrap_err();
        assert!(
            git.to_string().contains("git.commit"),
            "`git` is not one of the locked namespaces: {git}"
        );
    }

    #[test]
    fn granting_is_idempotent_and_ordered() {
        let config = config()
            .granting(["filesystem.read", "process.exec", "filesystem.read"])
            .unwrap();
        let names: Vec<String> = config
            .held
            .now()
            .granted
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(names, vec!["filesystem.read", "process.exec"]);
    }

    #[test]
    fn the_named_tool_set_parses_and_covers_every_tool() {
        let config = config().granting(tool_capabilities()).unwrap();
        assert_eq!(config.held.now().granted.len(), 19);
        // Every namespace the tools reach, and nothing else: no network and
        // no secrets. Agents, to delegate, join and cancel, and to message.
        for capability in &config.held.now().granted {
            assert!(matches!(
                capability.namespace(),
                oath_core::capability::CapabilityNamespace::Filesystem
                    | oath_core::capability::CapabilityNamespace::Process
                    | oath_core::capability::CapabilityNamespace::Artifact
                    | oath_core::capability::CapabilityNamespace::Browser
                    | oath_core::capability::CapabilityNamespace::Memory
                    | oath_core::capability::CapabilityNamespace::History
                    | oath_core::capability::CapabilityNamespace::Agents
                    | oath_core::capability::CapabilityNamespace::Settings
            ));
        }
        // Of memory, only reading, proposing and its own notes: curating,
        // pinning, deleting and administering are not an agent's.
        let memory: Vec<String> = config
            .held
            .now()
            .granted
            .iter()
            .filter(|c| c.namespace() == oath_core::capability::CapabilityNamespace::Memory)
            .map(ToString::to_string)
            .collect();
        assert_eq!(memory, vec!["memory.read", "memory.propose", "memory.note"]);
    }

    #[test]
    fn the_default_policy_describes_working_rather_than_permitting() {
        // Prompt semantics and runtime authority stay separate. A policy
        // fragment that reads like a grant invites a model to treat it as one.
        let policy = DEFAULT_SYSTEM_POLICY.to_lowercase();
        for granting in [
            "you may",
            "you are allowed",
            "permission to",
            "you have access",
        ] {
            assert!(
                !policy.contains(granting),
                "the policy reads like a grant: {granting}"
            );
        }
        assert!(policy.contains("expected_hash"));
        assert!(policy.contains("task contract"));
        // A turn ends in words once its work is done, never in another call for
        // a result it already has.
        assert!(policy.contains("answer the person and call no tool"));
        assert!(policy.contains("a result you already have"));
    }
}

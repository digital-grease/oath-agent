//! A person's first run, their keys and what an endpoint serves: what `oath
//! setup`, `oath model key`, `oath model discover` and `oath model add` need of
//! the host, re-exported and joined here so the command line reaches the
//! keyring, the protected key files, the catalog and discovery without
//! depending on the crates that hold them.
//!
//! - **Keys.** [`store_key`] keeps a key in the keyring entry its binding
//!   names where the Secret Service is judged reachable, and otherwise in
//!   the binding's protected file, saying which; [`remove_key`] removes
//!   both; [`key_status`] says where each declared binding's material is
//!   found, reading it through the host's own resolver and dropping it
//!   unread, never a value, a prefix or a length; [`kept_keys`] is each key
//!   already kept for a deployment, which `oath model add` offers rather
//!   than asking for a key again, and [`keyring_readers`] the bindings that
//!   read one keyring entry.
//! - **Models.** [`list_models`] asks an endpoint what it serves, and
//!   [`discovery::draft`] joins that with the shipped catalog
//!   ([`known_models`]) into a `models.toml` entry for the person to accept.
//! - **Every setting.** [`crate::options`] is what setup offers beside its
//!   questions; [`in_effect`] is what holds now and who set it, and
//!   [`models_refusal`], [`config_refusal`] and [`curator_refusal`] judge an
//!   answer as it is typed, in the readers' words.
//! - **Nothing to serve.** [`no_model_configured`] is the refusal a command
//!   gives before recording anything when no deployment is declared: the
//!   files the host looked in, and `oath setup`.

use std::sync::Arc;

use oath_core::inference::{CredentialSource, CredentialType};
pub use oath_execution::account::{AccountKeyring, valid_account_name};
use oath_execution::credential::{HostCredentialResolver, SecretServiceKeyring};
use oath_extensions::ExtensionDirectories;
use oath_extensions::credentials::BindingTarget;

pub use oath_core::inference::ProviderKind;
pub use oath_core::secret::{CredentialError, Secret};
pub use oath_execution::credential::{
    FoundIn, KEYS_DIRECTORY, KeyFileError, KeyFiles, KeyPlace, Keyring, RemovedKey,
    SESSION_BUS_VARIABLE, StoredKey,
};
pub use oath_inference::configuration::DeploymentDeclaration as Deployment;
pub use oath_inference::discovery::{self, DiscoveryError, Draft, Listed, Listing};
pub use oath_inference::known_models::{self, KnownModel};
pub use oath_inference::places;

/// Whether the keyring account `account`, of service [`KEYRING_SERVICE`],
/// holds access a cloud identity was given, which runs out within a day and is
/// given again, rather than anything of a person's.
#[must_use]
pub fn is_given_access(account: &str) -> bool {
    account
        .strip_prefix(oath_execution::cloud_access::CLOUD_ACCESS.keyring_prefix)
        .is_some_and(|rest| rest.starts_with(':'))
}

/// The file deployments are declared in.
pub const MODELS_FILE: &str = "models.toml";

/// The file credential bindings are declared in.
pub const CREDENTIALS_FILE: &str = "credentials.toml";

/// The file daily settings are in.
pub const CONFIG_FILE: &str = crate::instructions::CONFIG_FILE;

/// The keyring service a binding's conventional entry is under.
pub const KEYRING_SERVICE: &str = oath_inference::credential::KEYRING_SERVICE;

/// The Responses endpoint an OpenAI deployment uses when it names none.
pub const OPENAI_ENDPOINT: &str = oath_inference::openai::DEFAULT_ENDPOINT;

/// Google's own endpoint, the Interactions API's.
pub const GOOGLE_ENDPOINT: &str = oath_inference::google::DEFAULT_ENDPOINT;

/// Whether `name` is a binding's name, which a deployment `oath setup`
/// writes takes too, its binding being named after it: lowercase letters,
/// digits and single hyphens.
#[must_use]
pub fn valid_binding_name(name: &str) -> bool {
    oath_core::extension::valid_skill_name(name) && oath_core::inference::valid_catalog_name(name)
}

/// What `oath model discover` asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryTarget {
    /// The provider whose listing it is.
    pub provider: ProviderKind,
    /// The endpoint asked.
    pub endpoint: String,
    /// Whether it is confined to this host's network.
    pub local_network: bool,
    /// The binding whose material the listing is asked with, and its
    /// sources.
    pub binding: Option<(String, Vec<CredentialSource>)>,
    /// The workspace its calls are made in, where its place asks one.
    pub workspace: Option<String>,
    /// What its requests carry besides.
    pub headers: std::collections::BTreeMap<String, String>,
}

impl DiscoveryTarget {
    /// `provider`'s endpoint `endpoint`, with nothing more said of it.
    #[must_use]
    pub fn at(provider: ProviderKind, endpoint: &str) -> Self {
        Self {
            provider,
            endpoint: endpoint.to_owned(),
            local_network: false,
            binding: None,
            workspace: None,
            headers: std::collections::BTreeMap::new(),
        }
    }

    /// Where its listing is asked.
    fn place(&self) -> discovery::Place<'_> {
        discovery::Place {
            provider: self.provider,
            endpoint: &self.endpoint,
            reach: reach(self.local_network),
            workspace: self.workspace.as_deref(),
            beside: Some(&self.headers),
        }
    }
}

/// The deployment `target` names in the system's or the person's
/// `models.toml`, with its binding; or, for an `http` or `https` URL, the
/// compatible server there, asked with no credential.
///
/// # Errors
///
/// Why it names nothing discovery can ask: a deployment no file declares, a
/// scripted one, a plan's, or a file that does not read.
pub fn discovery_target(
    directories: &ExtensionDirectories,
    target: &str,
) -> Result<DiscoveryTarget, String> {
    if target.contains("://") {
        discovery::origin(target)
            .ok_or_else(|| format!("{target:?} is not an http or https URL"))?;
        return Ok(DiscoveryTarget::at(ProviderKind::OpenaiCompatible, target));
    }
    let declared = crate::models::read_declarations(directories).map_err(|e| e.to_string())?;
    let deployment = declared
        .deployments
        .iter()
        .find(|d| d.name == target)
        .ok_or_else(|| {
            format!("no models.toml declares a deployment `{target}`; name one, or a server's URL")
        })?;
    if deployment.provider == ProviderKind::Scripted {
        return Err(format!(
            "deployment `{target}` is scripted and serves no listing"
        ));
    }
    let binding = match &deployment.credential {
        None => None,
        Some(name) => {
            let bindings = oath_extensions::discover_credentials(directories).credentials;
            let found = bindings
                .bindings
                .iter()
                .find(|b| &b.name == name)
                .ok_or_else(|| {
                    format!(
                        "deployment `{target}` names credential `{name}`, which no \
                         credentials.toml declares"
                    )
                })?;
            if found.credential_type == CredentialType::CloudIdentity {
                return Err(format!(
                    "deployment `{target}` has no key, and a listing spends no identity token; \
                     `oath model probe {target}` checks it"
                ));
            }
            if found.credential_type != CredentialType::ApiKey {
                return Err(format!(
                    "deployment `{target}` is on a plan or a sign-in; `oath model catalog` lists \
                     a plan's models"
                ));
            }
            Some((found.name.clone(), found.storage_ref.clone()))
        }
    };
    Ok(DiscoveryTarget {
        provider: deployment.provider,
        endpoint: deployment.endpoint.clone(),
        local_network: deployment.local_network,
        binding,
        workspace: deployment.workspace.clone(),
        headers: deployment.headers.clone(),
    })
}

/// The variable that, in a build with the `test-unconfigured` feature
/// alone, lets `oath session new` record a session with no deployment
/// declared, so the command line's tests that are not about a first run need no
/// `models.toml`. A test of the refusal removes it.
pub const UNCONFIGURED_FOR_TESTS_VARIABLE: &str = "OATH_TEST_UNCONFIGURED";

/// Whether a command naming no model refuses when no deployment is
/// declared: always, but in a test build with
/// [`UNCONFIGURED_FOR_TESTS_VARIABLE`] set.
#[must_use]
pub fn refuses_unconfigured() -> bool {
    #[cfg(feature = "test-unconfigured")]
    if std::env::var_os(UNCONFIGURED_FOR_TESTS_VARIABLE).is_some() {
        return false;
    }
    true
}

/// The refusal a command that needs a deployment gives when none is
/// declared and none is named by a flag: the files the host looked in, and
/// the command that writes one.
#[must_use]
pub fn no_model_configured(directories: &ExtensionDirectories) -> String {
    let looked: Vec<String> = [&directories.system, &directories.user]
        .into_iter()
        .flatten()
        .map(|dir| dir.join(MODELS_FILE).display().to_string())
        .collect();
    let looked = if looked.is_empty() {
        "nowhere: no configuration directory could be found".to_owned()
    } else {
        format!("in {}", looked.join(" and "))
    };
    format!("no model is configured: oath looked {looked}; run `oath setup`")
}

/// The host's keyring: the Secret Service, over the session bus.
#[must_use]
pub fn keyring() -> Arc<dyn AccountKeyring> {
    Arc::new(SecretServiceKeyring::new())
}

/// Keep `material` as `binding`'s key, in the keyring entry `service` and
/// `account` where the keyring is judged reachable and takes it, else in the
/// binding's protected file under the host's state directory.
///
/// # Errors
///
/// Returns why the file could not be written, or why there is no state
/// directory to write it in.
pub fn store_key(
    binding: &str,
    service: &str,
    account: &str,
    material: &Secret,
) -> Result<StoredKey, KeyFileError> {
    let files = KeyFiles::host()?;
    oath_execution::credential::store_key(
        keyring().as_ref(),
        &files,
        binding,
        service,
        account,
        material,
    )
}

/// Remove `binding`'s key from its keyring entry, where the keyring can be
/// reached, and from its protected file.
///
/// # Errors
///
/// Returns why the file could not be removed.
pub fn remove_key(binding: &str, service: &str, account: &str) -> Result<RemovedKey, KeyFileError> {
    let files = KeyFiles::host()?;
    oath_execution::credential::remove_key(keyring().as_ref(), &files, binding, service, account)
}

/// Where a binding's material is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// Found in one of its sources.
    Found(FoundIn),
    /// Found nowhere, each source's reason kept.
    Nowhere(Vec<String>),
    /// A source refused it, as a file not the person's alone.
    Refused(String),
    /// A plan's account, and whether it is signed in.
    Account {
        /// The account.
        account: String,
        /// Its state, in words.
        state: String,
    },
    /// An MCP server's OAuth session, signed in with `oath extension login`.
    Session,
    /// A cloud identity: how its access is got, and what is held of it, in
    /// words.
    Workload(String),
}

/// One declared binding and where its material is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStatus {
    /// The binding's name.
    pub binding: String,
    /// What it is for, in words: `deployment sonnet`.
    pub target: String,
    /// Where its material is.
    pub source: KeySource,
}

/// What a binding is for, in words.
#[must_use]
pub fn target_words(target: &BindingTarget) -> String {
    match target {
        BindingTarget::Deployment(name) => format!("deployment {name}"),
        BindingTarget::Integration(name) => format!("integration {name}"),
        BindingTarget::Plugin(name) => format!("plugin {name}"),
        BindingTarget::Process(_) => "processes".to_owned(),
        BindingTarget::Search(service) => format!("searching with {service}"),
    }
}

/// Every binding the system's and the person's `credentials.toml` declare,
/// and where its material is found, read through the host's resolver and
/// dropped unread; and the bindings the files refused, with why. Records
/// nothing.
#[must_use]
pub fn key_status(directories: &ExtensionDirectories) -> (Vec<KeyStatus>, Vec<(String, String)>) {
    let declared = oath_extensions::discover_credentials(directories).credentials;
    let resolver = HostCredentialResolver::system();
    let accounts = oath_execution::account::AccountStore::host().ok();
    let identities = crate::cloud_identity::CloudIdentities::host();
    let statuses = declared
        .bindings
        .iter()
        .map(|binding| {
            let source = match (binding.credential_type, binding.storage_ref.as_slice()) {
                (CredentialType::Subscription, [CredentialSource::Account { account }]) => {
                    let state = match accounts.as_ref().map(|store| store.read(account)) {
                        None => "no state directory".to_owned(),
                        Some(Ok(Some(record))) if record.tokens.is_some() => "signed in".to_owned(),
                        Some(Ok(Some(_))) => "signed out".to_owned(),
                        Some(Ok(None)) => "not signed in".to_owned(),
                        Some(Err(error)) => error.to_string(),
                    };
                    KeySource::Account {
                        account: account.clone(),
                        state,
                    }
                }
                (CredentialType::OAuth, _) => KeySource::Session,
                // Said from what is held and what is there: nothing is
                // exchanged and no program is run.
                (CredentialType::CloudIdentity, [source]) => identities.as_ref().map_or_else(
                    |why| KeySource::Refused(why.clone()),
                    |host| KeySource::Workload(host.state(source)),
                ),
                (_, sources) => match resolver.find(&binding.name, sources) {
                    Ok((found, material)) => {
                        drop(material);
                        KeySource::Found(found)
                    }
                    Err(CredentialError::Missing { reasons, .. }) => KeySource::Nowhere(reasons),
                    Err(error) => KeySource::Refused(error.to_string()),
                },
            };
            KeyStatus {
                binding: binding.name.clone(),
                target: target_words(&binding.target),
                source,
            }
        })
        .collect();
    let refused = declared
        .refused
        .iter()
        .map(|(name, refusal)| (name.clone(), refusal.to_string()))
        .collect();
    (statuses, refused)
}

/// How the calls of some deployments are let in, as the files declare it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAccess {
    /// The credential binding.
    pub binding: String,
    /// The deployments it is for, by name.
    pub deployments: Vec<String>,
    /// What it is.
    pub by: AccessBy,
}

/// What lets a deployment's calls in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessBy {
    /// A plan of the account so named here, which its person signs in to.
    Plan {
        /// The account.
        account: String,
    },
    /// A key, kept in the keyring entry named.
    Key {
        /// Its service.
        service: String,
        /// Its account.
        account: String,
    },
    /// A key that is read from where this host keeps none, as a variable of its environment.
    KeyElsewhere,
    /// An identity something else vouches for.
    Identity,
}

/// What the deployments the system's and the person's `models.toml` declare are reached by, each credential once, in
/// the order they come. Whether it is there is its host's to say, which makes the calls.
///
/// # Errors
///
/// Returns why the files could not be read.
pub fn models_access(directories: &ExtensionDirectories) -> crate::RuntimeResult<Vec<ModelAccess>> {
    let declared = crate::models::read_declarations(directories)?.deployments;
    let bindings = oath_extensions::discover_credentials(directories)
        .credentials
        .bindings;
    let mut access: Vec<ModelAccess> = Vec::new();
    for deployment in &declared {
        let Some(name) = &deployment.credential else {
            continue;
        };
        if let Some(known) = access.iter_mut().find(|known| known.binding == *name) {
            known.deployments.push(deployment.name.clone());
            continue;
        }
        let binding = bindings.iter().find(|binding| binding.name == *name);
        let by = match binding.map(|b| (b.credential_type, b.storage_ref.as_slice())) {
            Some((CredentialType::Subscription, [CredentialSource::Account { account }])) => {
                AccessBy::Plan {
                    account: account.clone(),
                }
            }
            Some((CredentialType::CloudIdentity, _)) => AccessBy::Identity,
            Some((_, sources)) => (sources.iter())
                .find_map(|source| match source {
                    CredentialSource::Keyring { service, account } => Some(AccessBy::Key {
                        service: service.clone(),
                        account: account.clone(),
                    }),
                    _ => None,
                })
                .unwrap_or(AccessBy::KeyElsewhere),
            // Named and not declared: a key for it is kept under its conventional entry.
            None => AccessBy::Key {
                service: KEYRING_SERVICE.to_owned(),
                account: name.clone(),
            },
        };
        access.push(ModelAccess {
            binding: name.clone(),
            deployments: vec![deployment.name.clone()],
            by,
        });
    }
    Ok(access)
}

/// A key already kept for a deployment, which `oath model add` offers to
/// another deployment of the same provider at the same address.
///
/// A key given once is not asked for again. A binding is for
/// the one deployment it names, and a deployment naming a binding declared
/// for another refuses the host, so that a key never goes where it was not
/// meant to go. The new deployment therefore takes a binding of its own,
/// declared for it, that reads this one's keyring entry: in a keyring the
/// key is kept once, both bindings reading it; where no keyring can be
/// reached, a binding's protected file is its own
/// (`keys/<binding>.key`), so the new one keeps a copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptKey {
    /// The binding.
    pub binding: String,
    /// The deployment it is declared for, which names it.
    pub deployment: String,
    /// That deployment's provider.
    pub provider: ProviderKind,
    /// That deployment's endpoint.
    pub endpoint: String,
    /// The keyring entry the binding reads: its service.
    pub service: String,
    /// The keyring entry the binding reads: its account.
    pub account: String,
    /// The variable the binding reads last, where it names one.
    pub environment: Option<String>,
    /// The binding's sources, in order, to read its key with
    /// [`resolve_key`].
    pub sources: Vec<CredentialSource>,
    /// Where its material was found: its keyring entry or its protected
    /// file, never a variable alone.
    pub found: FoundIn,
}

/// Every key kept for a deployment the system's and the person's
/// `models.toml` declare: an `API_KEY` binding declared for the deployment
/// that names it, reading a keyring entry, whose material the host's
/// resolver finds in that entry or in the binding's protected file. The
/// material is read and dropped unread, as [`key_status`] reads it. None
/// where either file does not read: the write that would follow refuses
/// it. Records nothing.
#[must_use]
pub fn kept_keys(directories: &ExtensionDirectories) -> Vec<KeptKey> {
    let Ok(declared) = crate::models::read_declarations(directories) else {
        return Vec::new();
    };
    let bindings = oath_extensions::discover_credentials(directories)
        .credentials
        .bindings;
    let resolver = HostCredentialResolver::system();
    declared
        .deployments
        .iter()
        .filter_map(|deployment| {
            let name = deployment.credential.as_ref()?;
            let binding = bindings.iter().find(|b| {
                &b.name == name
                    && b.credential_type == CredentialType::ApiKey
                    && b.target == BindingTarget::Deployment(deployment.name.clone())
            })?;
            let (service, account) = binding.storage_ref.iter().find_map(|s| match s {
                CredentialSource::Keyring { service, account } => {
                    Some((service.clone(), account.clone()))
                }
                _ => None,
            })?;
            let environment = binding.storage_ref.iter().find_map(|s| match s {
                CredentialSource::Environment { variable } => Some(variable.clone()),
                _ => None,
            });
            let found = match resolver.find(&binding.name, &binding.storage_ref) {
                Ok((found @ (FoundIn::Keyring | FoundIn::File), material)) => {
                    drop(material);
                    found
                }
                _ => return None,
            };
            Some(KeptKey {
                binding: binding.name.clone(),
                deployment: deployment.name.clone(),
                provider: deployment.provider,
                endpoint: deployment.endpoint.clone(),
                service,
                account,
                environment,
                sources: binding.storage_ref.clone(),
                found,
            })
        })
        .collect()
}

/// The bindings the system's and the person's `credentials.toml` declare
/// that read the keyring entry `service`, `account`.
#[must_use]
pub fn keyring_readers(
    directories: &ExtensionDirectories,
    service: &str,
    account: &str,
) -> Vec<String> {
    oath_extensions::discover_credentials(directories)
        .credentials
        .bindings
        .iter()
        .filter(|binding| {
            binding.storage_ref.iter().any(|source| {
                matches!(source, CredentialSource::Keyring { service: s, account: a }
                    if s == service && a == account)
            })
        })
        .map(|binding| binding.name.clone())
        .collect()
}

/// Where `oath model key set` keeps the key of the binding named `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyEntry {
    /// No file declares it: its conventional entry, service `oath` and
    /// account its name, as `oath setup` declares one.
    Undeclared,
    /// Declared, with the keyring entry it names.
    Keyring {
        /// The service.
        service: String,
        /// The account.
        account: String,
    },
    /// Declared, reading no keyring entry, so a key stored for it would be
    /// read from nowhere: refused.
    NoKeyring,
    /// A plan's account or an MCP session, signed in rather than given a
    /// key: refused.
    SignedIn,
    /// A cloud identity, whose access is got and never given: refused.
    Workload,
}

/// Where the binding `name`, as the system's and the person's
/// `credentials.toml` declare it, keeps a key.
#[must_use]
pub fn key_entry(directories: &ExtensionDirectories, name: &str) -> KeyEntry {
    let declared = oath_extensions::discover_credentials(directories).credentials;
    let Some(binding) = declared.bindings.iter().find(|b| b.name == name) else {
        return KeyEntry::Undeclared;
    };
    if matches!(
        binding.credential_type,
        CredentialType::Subscription | CredentialType::OAuth
    ) {
        return KeyEntry::SignedIn;
    }
    if binding.credential_type == CredentialType::CloudIdentity {
        return KeyEntry::Workload;
    }
    binding
        .storage_ref
        .iter()
        .find_map(|source| match source {
            CredentialSource::Keyring { service, account } => Some(KeyEntry::Keyring {
                service: service.clone(),
                account: account.clone(),
            }),
            _ => None,
        })
        .unwrap_or(KeyEntry::NoKeyring)
}

/// The material of the binding `name`, its sources `sources`, read by the
/// host's resolver: for asking an endpoint's listing.
///
/// # Errors
///
/// Returns why no source answered.
pub fn resolve_key(name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError> {
    use oath_core::secret::CredentialResolver as _;
    HostCredentialResolver::system().resolve(name, sources)
}

/// Ask `target`'s endpoint what it serves, with the key `credential` where it
/// needs one: HTTPS anywhere and plain HTTP to loopback, or, for a
/// compatible deployment on this host's network, that network alone.
///
/// # Errors
///
/// Returns [`DiscoveryError`] when the listing cannot be had.
pub async fn list_models(
    target: &DiscoveryTarget,
    credential: Option<&Secret>,
) -> Result<Listing, DiscoveryError> {
    let transport = transport().map_err(|detail| DiscoveryError::Transport {
        url: target.endpoint.clone(),
        detail,
    })?;
    discovery::list(&transport, &target.place(), credential).await
}

/// As [`list_models`], asked with no key, as a deployment read from `source` is reached: what
/// it is given access by is run or exchanged as a call of its would have it.
///
/// # Errors
///
/// Returns [`DiscoveryError`] when the listing cannot be had.
pub async fn list_by(
    target: &DiscoveryTarget,
    source: &CredentialSource,
) -> Result<Listing, DiscoveryError> {
    let failed = |detail: String| DiscoveryError::Transport {
        url: target.endpoint.clone(),
        detail,
    };
    let transport = transport().map_err(failed)?;
    let identities = crate::cloud_identity::CloudIdentities::host().map_err(failed)?;
    let access = match source {
        CredentialSource::AwsCommand(_) => identities
            .sessions("setup", source)
            .map(|sessions| oath_inference::access::Access::signed(std::sync::Arc::new(sessions))),
        _ => identities
            .of("setup", source)
            .map(|identity| oath_inference::access::Access::tokens(std::sync::Arc::new(identity))),
    }
    .map_err(failed)?;
    discovery::list_by(&transport, &target.place(), &access).await
}

fn transport() -> Result<oath_inference::http::HyperTransport, String> {
    oath_inference::http::HyperTransport::new().map_err(|e| e.to_string())
}

const fn reach(local_network: bool) -> oath_inference::http::Reach {
    if local_network {
        oath_inference::http::Reach::ThisNetwork { plain_http: true }
    } else {
        oath_inference::http::Reach::Anywhere
    }
}

/// Learn how much of `listed` the server at `endpoint` reads at once, loading the model there
/// with `load`: [`discovery::served_window`].
pub async fn served_window(
    endpoint: &str,
    credential: Option<&Secret>,
    local_network: bool,
    load: bool,
    listed: &mut Listed,
) {
    if let Ok(transport) = transport() {
        let reach = reach(local_network);
        discovery::served_window(&transport, endpoint, credential, reach, load, listed).await;
    }
}

/// Have the server at `endpoint` read `tokens` of `listed` at once: [`discovery::make_room`].
///
/// # Errors
///
/// Why it does not.
pub async fn make_room(
    endpoint: &str,
    credential: Option<&Secret>,
    local_network: bool,
    tokens: u64,
    listed: &mut Listed,
) -> Result<(), String> {
    let reach = reach(local_network);
    discovery::make_room(&transport()?, endpoint, credential, reach, tokens, listed).await
}

/// Whether `text`, as the person's `models.toml` at `path`, is read by the
/// host beside the system's file in `system`: alone, merged, and every
/// deployment naming a model either declares (a file is parsed with the host's
/// own reader before it is written). The reason, placed in the file, when it is
/// not.
///
/// # Errors
///
/// The reason it would refuse a host's start.
pub fn check_models(
    system: Option<&std::path::Path>,
    path: &std::path::Path,
    text: &str,
) -> Result<(), String> {
    use oath_core::config_error::{ConfigError, ConfigLayer};
    use oath_inference::configuration;
    let user = configuration::read(text).map_err(|e| {
        ConfigError::in_file(path, Some(ConfigLayer::Person), text, e.fault().clone()).to_string()
    })?;
    configuration::merge(system_models(system)?, user)
        .map(|_| ())
        .map_err(|e| {
            ConfigError::in_file(path, Some(ConfigLayer::Person), text, e.fault().clone())
                .to_string()
        })
}

/// What the system's `models.toml` in `system` declares, nothing where there
/// is none.
fn system_models(
    system: Option<&std::path::Path>,
) -> Result<oath_inference::configuration::Declarations, String> {
    use oath_core::config_error::ConfigLayer;
    match system {
        Some(dir) => crate::models::check_file(&dir.join(MODELS_FILE), ConfigLayer::System)
            .map(|read| read.0)
            .map_err(|e| e.to_string()),
        None => Ok(oath_inference::configuration::Declarations::default()),
    }
}

/// What `text`, as the person's `models.toml`, and the system's in `system`
/// declare together, or why the host would refuse them, in the reader's words
/// and naming no line: `text` is one a person is still changing.
fn declared(
    system: Option<&std::path::Path>,
    text: &str,
) -> Result<oath_inference::configuration::Declarations, String> {
    use oath_inference::configuration;
    let said = |e: configuration::ConfigurationError| e.fault().message.clone();
    let person = configuration::read(text).map_err(said)?;
    configuration::merge(system_models(system)?, person).map_err(said)
}

/// Why the host would refuse `text` as the person's `models.toml` beside the
/// system's in `system`, as [`check_models`] finds it, naming no line: for an
/// answer judged as it is typed.
#[must_use]
pub fn models_refusal(system: Option<&std::path::Path>, text: &str) -> Option<String> {
    declared(system, text).err()
}

/// Why the host would set aside or refuse `text` as the person's
/// `config.toml`, naming the key and no line: for an answer judged as it is
/// typed.
#[must_use]
pub fn config_refusal(text: &str) -> Option<String> {
    crate::instructions::parse_config_values(text)
        .err()
        .map(|fault| format!("{} {}", fault.key, fault.message))
}

/// Whether `text`, as the person's `config.toml` at `path`, is one the host
/// reads rather than sets aside.
///
/// # Errors
///
/// The reason it would be set aside, placed in the file.
pub fn check_config(path: &std::path::Path, text: &str) -> Result<(), String> {
    use oath_core::config_error::{ConfigError, ConfigLayer};
    crate::instructions::parse_config_values(text)
        .map(|_| ())
        .map_err(|fault| {
            ConfigError::in_file(path, Some(ConfigLayer::Person), text, fault).to_string()
        })
}

/// Why the deployment `config`'s `memory.curator` names could not curate, with
/// `models` as the person's `models.toml` and the system's in `system`: a host
/// refuses to start on it. None where it names none, or where either text does
/// not read, which its own check says.
#[must_use]
pub fn curator_refusal(
    system: Option<&std::path::Path>,
    models: &str,
    config: &str,
) -> Option<String> {
    let (values, _) = crate::instructions::parse_config_values(config).ok()?;
    let name = values.memory.curator?;
    let declared = declared(system, models).ok()?;
    let deployment = declared.deployments.iter().find(|d| d.name == name);
    crate::models::curator_refusal(&name, deployment.map(|d| d.workloads.as_slice()))
}

/// One `config.toml` setting in effect, and which layer set it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InEffect {
    /// Its dotted key.
    pub key: &'static str,
    /// Its value.
    pub value: serde_json::Value,
    /// Whose it is.
    pub source: crate::effective::ValueSource,
}

/// Every setting with a value in effect were `person` the person's
/// `config.toml`: the compiled defaults, the system's file in `system` over
/// them and `person` over both, key by key. `verify.required` alone is joined,
/// since every file's entries apply; it is given here as each file's own.
#[must_use]
pub fn in_effect(system: Option<&std::path::Path>, person: &str) -> Vec<InEffect> {
    use crate::effective::ValueSource;
    use crate::instructions::{FileState, read_config_file};
    let mut out: Vec<InEffect> = Vec::new();
    let mut lay = |source: ValueSource, entries: Vec<(&'static str, serde_json::Value)>| {
        for (key, value) in entries {
            out.retain(|held| held.key != key);
            out.push(InEffect { key, value, source });
        }
    };
    lay(ValueSource::Default, crate::instructions::default_entries());
    if let Some(dir) = system
        && let (FileState::Found { values, .. }, _) = read_config_file(
            &dir.join(CONFIG_FILE),
            oath_core::config_error::ConfigLayer::System,
        )
    {
        lay(ValueSource::System, values.entries());
    }
    if let Ok((values, _)) = crate::instructions::parse_config_values(person) {
        lay(ValueSource::Person, values.entries());
    }
    out
}

/// Whether `text`, as the person's `credentials.toml` at `path`, is read by
/// the host whole: the file, and every binding in it. The first refusal,
/// placed in the file, when it is not.
///
/// # Errors
///
/// The reason the file, or a binding of it, is refused.
pub fn check_credentials(path: &std::path::Path, text: &str) -> Result<(), String> {
    let read = oath_extensions::credentials::read_file(
        path,
        oath_core::config_error::ConfigLayer::Person,
        text,
    )
    .map_err(|e| e.to_string())?;
    match read.refused.first() {
        Some((name, refusal)) => Err(format!("binding `{name}`: {refusal}")),
        None => Ok(()),
    }
}

/// A probe's failure in a provider failure's terms: the deployment, its
/// endpoint's host, what failed and the next step.
#[must_use]
pub fn probe_failure(
    error: &crate::RuntimeError,
    deployment: &str,
    model: &str,
    endpoint: &str,
) -> String {
    use oath_inference::error::{endpoint_host, next_step};
    use oath_inference::probe::ProbeError;
    let host = endpoint_host(endpoint);
    let at = host
        .as_deref()
        .map_or_else(String::new, |host| format!(" ({host})"));
    match error {
        crate::RuntimeError::Probe(ProbeError::Inconclusive { check, error }) => format!(
            "the probe of {deployment}{at} could not be concluded at its {check} check: {} \
             {}; {}",
            error.class.as_str(),
            error.message,
            next_step(error.class, deployment, model, host.as_deref())
        ),
        other => format!("the probe of {deployment}{at} failed: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A file setup would write is read by the host's own readers first; a
    // binding refused, or a model a deployment names that neither file
    // declares, refuses it.
    #[test]
    fn a_file_the_host_would_refuse_is_never_written() {
        let path = std::path::Path::new("/home/someone/.config/oath/credentials.toml");
        let good = "schema_version = 1\n[credentials.a]\ndeployment = \"a\"\n\
                    keyring = { service = \"oath\", account = \"a\" }\n";
        assert!(check_credentials(path, good).is_ok());
        let bad = good.replace("deployment = \"a\"", "deployment = \"a\"\ntoken = \"x\"");
        assert!(
            check_credentials(path, &bad)
                .unwrap_err()
                .contains("binding `a`")
        );
        let models = std::path::Path::new("/home/someone/.config/oath/models.toml");
        let dangling = "schema_version = 1\n[deployments.d]\nmodel = \"nowhere\"\n\
                        provider = \"openai_compatible\"\nprovider_model = \"m\"\n\
                        endpoint = \"http://127.0.0.1:1/v1/chat/completions\"\n";
        assert!(check_models(None, models, dangling).is_err());
        let declared = format!(
            "{dangling}[models.nowhere]\nfamily = \"f\"\nversion = \"1\"\n\
             context_limit = 10\noutput_limit = 1\n"
        );
        assert!(check_models(None, models, &declared).is_ok());
    }

    // The refusal names both files the host looked in, and `oath setup`.
    #[test]
    fn nothing_configured_names_where_oath_looked_and_setup() {
        let directories = ExtensionDirectories {
            system: Some("/etc/oath".into()),
            user: Some("/home/someone/.config/oath".into()),
            project: false,
        };
        assert_eq!(
            no_model_configured(&directories),
            "no model is configured: oath looked in /etc/oath/models.toml and \
             /home/someone/.config/oath/models.toml; run `oath setup`"
        );
    }
}

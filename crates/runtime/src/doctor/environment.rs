//! The machine's half of `oath doctor`, which runs beside a serving daemon
//! as well as without one, and writes nothing.
//!
//! Each check is a finding with its consequence and its fix
//! ([`EnvironmentFinding`]), by the labels and weights of
//! [`oath_store::doctor::FindingKind`]:
//!
//! - `sandbox_unavailable`, a defect: bubblewrap, or the shell that
//!   launches it, not in the system directories, or a trivial sandbox
//!   failing for another reason than its user namespace;
//! - `user_namespaces_refused`, a defect: the trivial sandbox refused its
//!   user namespace, or the kernel's settings refuse every one, the
//!   kernel's AppArmor restriction named where it is set;
//! - `cgroup_unavailable`, a defect: no delegated cgroup by any three ways,
//!   naming each tried and what answered;
//! - `cover_not_laid_again`, information: a made-up secret, replaced while a
//!   sandbox was shown its folder, was not hidden from it again, so each program
//!   an agent has running ends as its person saves one;
//! - `prlimit_missing`, a defect;
//! - `uv_missing`, information;
//! - `file_program_missing`, information: which of the programs that show what only
//!   they can of a file looked at are not there, and what each would;
//! - `keyring_unreachable`, information, naming why;
//! - `credential_source_missing`, information: the file or program a
//!   deployment's cloud identity comes from is not there, nothing read of the
//!   one and the other not run ([`credential_sources`]);
//! - `model_leaving`, information, with `--deployments`: a model a deployment serves that
//!   its provider's listing says is being taken out of service, and when.
//! - `model_takes_more`, information: a declared model whose provider says it reads
//!   what its entry does not say it does ([`undeclared`]);
//! - `search_unanswered`, information: nobody can search the web for the person's
//!   agents, or whoever they named cannot be asked ([`searching`]);
//! - `settings_unread`, information: the capabilities the person lists for their agents leave
//!   out reading oath's own settings ([`settings_unread`]);
//! - `browser_unready`, information: the person's agents have no browser
//!   ([`browser`]);
//! - `socket_path_too_long`, a defect;
//! - `deployment_unreachable`, information, with `--deployments`
//!   ([`deployments`]): each declared deployment's provider asked for its
//!   model listing, which no provider charges for, in a provider error's
//!   terms.
//!
//! The trivial sandbox is the host's own probe, `true` with no folder, in a
//! cgroup of its own that ends whole; it runs only once bubblewrap, its
//! shell, `prlimit` and the cgroup are there, since without any of them
//! there is nothing to try. What the machine is asked goes through
//! [`Machine`], so a test can lay a host out under a temporary root and
//! stand a probe in for the backend's. A serving daemon's replaced
//! executable and changed configuration (`executable_replaced`,
//! `configuration_changed`) are read by the command line, which reaches
//! the daemon, and made with [`EnvironmentFinding::new`] as these are.

use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use oath_execution::sandbox::environment as sandbox;
use oath_store::doctor::{FindingKind, Weight};

pub use oath_execution::sandbox::environment::{PROGRAM_NAME_MAX, Ran, valid_program_name};

/// `oath doctor --run`'s: `program --version` in a sandbox, told whether it
/// ran, with the person's `toolchain` laid over it as over a command's: its
/// folders, their secret paths masked by the built-in globs, its `PATH` entries
/// and its build cache.
pub async fn run(
    program: &str,
    toolchain: Option<std::sync::Arc<oath_execution::sandbox::toolchain::Toolchain>>,
) -> Ran {
    sandbox::version_of(program, toolchain).await
}

/// One thing the machine's checks found: its kind, what it is about, what
/// it means for the host, and how to fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentFinding {
    /// Its kind, which names it and weighs it.
    pub kind: FindingKind,
    /// What it is about.
    pub subject: String,
    /// What is wrong, and what it means for the host.
    pub detail: String,
    /// What a person can do about it.
    pub fix: Option<String>,
}

impl EnvironmentFinding {
    /// A finding.
    pub fn new(
        kind: FindingKind,
        subject: impl Into<String>,
        detail: impl Into<String>,
        fix: Option<String>,
    ) -> Self {
        Self {
            kind,
            subject: subject.into(),
            detail: detail.into(),
            fix,
        }
    }

    /// Whether it fails the check. No machine's finding is an unresolved
    /// `UNKNOWN`, so `--strict` changes none.
    #[must_use]
    pub const fn weight(&self) -> Weight {
        self.kind.weight(false)
    }
}

/// How `--redact` rewrites a report for a bug report: each folder's path
/// by a short digest of it, then the person's home by `~`, then every
/// credential `oath_core::secret::redact` finds, in every string.
#[derive(Debug, Default)]
pub struct Redaction {
    /// Each folder and what replaces it, the longest first, so a folder
    /// within another is replaced whole.
    folders: Vec<(String, String)>,
    home: Option<String>,
}

/// How many hexadecimal digits of a folder's digest stand for it.
///
/// **Provisional**: enough that two of a person's folders do not share
/// one, short enough to read.
const FOLDER_DIGEST_DIGITS: usize = 12;

impl Redaction {
    /// For `folders`, and `home` when it is a directory below the root.
    pub fn new(
        folders: impl IntoIterator<Item = String>,
        home: Option<std::path::PathBuf>,
    ) -> Self {
        let mut folders: Vec<(String, String)> = folders
            .into_iter()
            .map(|folder| folder.trim_end_matches('/').to_owned())
            .filter(|folder| folder.len() > 1)
            .map(|folder| {
                let digest = oath_store::artifact::content_digest(folder.as_bytes()).to_string();
                let hex = digest.rsplit(':').next().unwrap_or(&digest);
                let short: String = hex.chars().take(FOLDER_DIGEST_DIGITS).collect();
                (folder, format!("<folder {short}>"))
            })
            .collect();
        folders.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        folders.dedup_by(|a, b| a.0 == b.0);
        let home = home
            .map(|home| home.display().to_string().trim_end_matches('/').to_owned())
            .filter(|home| home.len() > 1);
        Self { folders, home }
    }

    /// `text`, redacted.
    pub fn text(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for (folder, digest) in &self.folders {
            out = out.replace(folder.as_str(), digest);
        }
        if let Some(home) = &self.home {
            out = out.replace(home.as_str(), "~");
        }
        oath_core::secret::redact(&out).into_owned()
    }

    /// Every string in `value`, keys among them, redacted.
    pub fn apply(&self, value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text) => *text = self.text(text),
            serde_json::Value::Array(items) => items.iter_mut().for_each(|item| self.apply(item)),
            serde_json::Value::Object(map) => {
                let entries = std::mem::take(map);
                for (key, mut item) in entries {
                    self.apply(&mut item);
                    map.insert(self.text(&key), item);
                }
            }
            _ => {}
        }
    }
}

/// What the machine's checks ask of the machine.
#[async_trait]
pub trait Machine: Send + Sync {
    /// The filesystem root the system directories and the kernel's settings
    /// are read under: `/` for this host.
    fn root(&self) -> &Path;

    /// Whether this process has a delegated cgroup for its sandboxes, and
    /// why not.
    ///
    /// # Errors
    ///
    /// Why there is none.
    fn cgroup(&self) -> Result<(), String>;

    /// The trivial sandbox: `true`, with no folder, in a cgroup of its own.
    ///
    /// # Errors
    ///
    /// Why it did not run, in the backend's words.
    async fn trivial_sandbox(&self) -> Result<(), String>;

    /// Whether what hides a secret from a sandbox is put back once the file is
    /// replaced: nothing to say for a machine that does not try.
    ///
    /// # Errors
    ///
    /// Why it was not.
    async fn cover_laid_again(&self) -> Result<(), String> {
        Ok(())
    }

    /// Whether the keyring can be reached, and why not.
    ///
    /// # Errors
    ///
    /// Which part is missing.
    fn keyring(&self) -> Result<(), String>;

    /// Where the person's build cache is, whether or not it exists: none for a
    /// machine that names none.
    fn build_cache(&self) -> Option<std::path::PathBuf> {
        None
    }
}

/// This host, as a host's start finds it.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThisMachine;

#[async_trait]
impl Machine for ThisMachine {
    fn root(&self) -> &Path {
        Path::new("/")
    }

    fn cgroup(&self) -> Result<(), String> {
        sandbox::cgroup()
    }

    async fn trivial_sandbox(&self) -> Result<(), String> {
        sandbox::trivial_sandbox().await
    }

    async fn cover_laid_again(&self) -> Result<(), String> {
        sandbox::cover_laid_again().await
    }

    fn keyring(&self) -> Result<(), String> {
        use oath_execution::credential::Keyring as _;
        oath_execution::credential::SecretServiceKeyring::new().reachable()
    }

    fn build_cache(&self) -> Option<std::path::PathBuf> {
        crate::settings::build_cache_dir()
    }
}

/// The client socket a daemon would bind, and the longest path one holds.
#[derive(Debug, Clone, Copy)]
pub struct Socket<'a> {
    /// Its path.
    pub path: &'a Path,
    /// The longest path a Unix socket's address holds, less its zero.
    pub max: usize,
}

/// What no sandbox running means, said once for each finding that stops
/// every one.
const NOTHING_RUNS: &str = "no command, kernel, skill or server will run";

/// The machine's checks, in the order a launch meets them, then the
/// keyring's and the socket's.
pub async fn check(machine: &dyn Machine, socket: Option<Socket<'_>>) -> Vec<EnvironmentFinding> {
    let root = machine.root();
    let mut found = Vec::new();
    let launcher = sandbox::launcher_under(root);
    if launcher.is_none() {
        found.push(EnvironmentFinding::new(
            FindingKind::SandboxUnavailable,
            "bwrap",
            format!(
                "bubblewrap is not in the system directories ({}), and never looked for on a \
                 PATH: {NOTHING_RUNS}",
                sandbox::launcher_candidates().join(", ")
            ),
            Some("install bubblewrap from the system's packages (`bubblewrap`)".to_owned()),
        ));
    }
    let shell = sandbox::launcher_shell_under(root);
    if !shell {
        found.push(EnvironmentFinding::new(
            FindingKind::SandboxUnavailable,
            "/bin/sh",
            format!("/bin/sh, which launches every sandbox, is not there: {NOTHING_RUNS}"),
            Some("install the system's shell".to_owned()),
        ));
    }
    let prlimit = sandbox::prlimit_under(root);
    if !prlimit {
        found.push(EnvironmentFinding::new(
            FindingKind::PrlimitMissing,
            sandbox::prlimit_path(),
            format!(
                "{} is not there, and it applies each sandbox's limits inside it: {NOTHING_RUNS}",
                sandbox::prlimit_path()
            ),
            Some("install util-linux, which holds prlimit".to_owned()),
        ));
    }
    let cgroup = machine.cgroup();
    if let Err(why) = &cgroup {
        found.push(EnvironmentFinding::new(
            FindingKind::CgroupUnavailable,
            "the host's cgroup",
            format!(
                "no delegated cgroup with the memory, pids and cpu controllers for the host's \
                 sandboxes: {why}; {NOTHING_RUNS}"
            ),
            Some(
                "run oath where a systemd user manager answers on the session bus, whose \
                 user@.service delegates pids, memory and cpu, or as the user service \
                 (`oath daemon install-service --enable`)"
                    .to_owned(),
            ),
        ));
    }
    let settings = sandbox::UserNamespaces::read_under(root);
    if launcher.is_some() && shell && prlimit && cgroup.is_ok() {
        if let Err(detail) = machine.trivial_sandbox().await {
            found.push(sandbox_failed(&detail, &settings));
        } else if let Err(why) = machine.cover_laid_again().await {
            found.push(EnvironmentFinding::new(
                FindingKind::CoverNotLaidAgain,
                "secrets saved while a program runs",
                format!(
                    "what hides a secret file from an agent's program was not put back once the \
                     file was replaced ({}): nothing is left uncovered, so each program an agent \
                     has running in a folder is ended as you save a secret or replace a \
                     repository in it",
                    one_line(&why)
                ),
                Some(
                    "allow oath to enter the user namespaces it makes, which a security module \
                     of the system may refuse"
                        .to_owned(),
                ),
            ));
        }
    } else if let Some(off) = settings.turned_off() {
        // Nothing to try a sandbox with, and the kernel's settings alone
        // already say its user namespace would be refused.
        found.push(EnvironmentFinding::new(
            FindingKind::UserNamespacesRefused,
            "user namespaces",
            format!("{off}; no trivial sandbox was tried, since what launches one is missing"),
            None,
        ));
    }
    if oath_execution::python::provision::find_uv_under(root).is_none() {
        found.push(EnvironmentFinding::new(
            FindingKind::UvMissing,
            "uv",
            format!(
                "uv is not in the system directories ({}): Python, kernels and executable skills \
                 will not run; everything else does",
                oath_execution::python::provision::uv_directories().join(", ")
            ),
            Some(
                "install uv where the system keeps programs, /usr/local/bin among them".to_owned(),
            ),
        ));
    }
    let missing: Vec<&oath_core::look::Helper> = oath_core::look::HELPERS
        .iter()
        .filter(|helper| helper.below(root).is_none())
        .collect();
    if !missing.is_empty() {
        let each: Vec<String> = missing
            .iter()
            .map(|helper| format!("`{}`: {}", helper.names[0], helper.does))
            .collect();
        let packages: Vec<&str> = missing.iter().map(|helper| helper.package).collect();
        found.push(EnvironmentFinding::new(
            FindingKind::FileProgramMissing,
            "looking at files",
            format!(
                "an agent that looks at a file is not shown what only a program not in the \
                 system directories could show it: {}; everything else of a file it is",
                each.join("; ")
            ),
            Some(format!(
                "install what you want of {} from the system's packages",
                packages.join(", ")
            )),
        ));
    }
    if let Err(why) = machine.keyring() {
        found.push(EnvironmentFinding::new(
            FindingKind::KeyringUnreachable,
            "the keyring",
            format!(
                "the Secret Service cannot be reached ({why}): a key `oath model key set` stores \
                 is kept in a protected file under the state directory instead, readable by \
                 this user alone"
            ),
            Some(
                "start a Secret Service in the session, with DBUS_SESSION_BUS_ADDRESS set, or \
                 keep keys in protected files"
                    .to_owned(),
            ),
        ));
    }
    if let Some(socket) = socket {
        let length = socket.path.as_os_str().len();
        if length > socket.max {
            found.push(EnvironmentFinding::new(
                FindingKind::SocketPathTooLong,
                socket.path.display().to_string(),
                format!(
                    "the client socket's path is {length} bytes, longer than the {} a Unix \
                     socket's path holds: no daemon can start here",
                    socket.max
                ),
                Some(
                    "set a shorter XDG_RUNTIME_DIR, or name a shorter socket with --socket"
                        .to_owned(),
                ),
            ));
        }
    }
    if let Some(cache) = machine.build_cache() {
        found.extend(build_cache_size(&cache));
    }
    found
}

/// Each cloud identity `directories`' `credentials.toml` declare whose token's
/// file or whose program is not there, `credential_source_missing`,
/// information. No token is read and no program run: `oath model probe` proves
/// one end to end.
#[must_use]
pub fn credential_sources(
    directories: &oath_extensions::ExtensionDirectories,
) -> Vec<EnvironmentFinding> {
    oath_extensions::discover_credentials(directories)
        .credentials
        .bindings
        .iter()
        .filter_map(|binding| {
            let why = binding
                .storage_ref
                .iter()
                .find_map(crate::cloud_identity::missing_from)?;
            Some(EnvironmentFinding::new(
                FindingKind::CredentialSourceMissing,
                format!("credential {}", binding.name),
                format!(
                    "{}: {} can be given no access",
                    one_line(&why),
                    crate::first_run::target_words(&binding.target)
                ),
                Some(
                    "put it there, or name where it is in credentials.toml; `oath model probe` \
                     then checks the whole"
                        .to_owned(),
                ),
            ))
        })
        .collect()
}

/// Each model `directories`' `models.toml` declare that is known to read what its entry
/// does not say it does, `model_takes_more`, information: a file written before oath
/// could send such a thing says nothing of it, and what is not declared is not used.
#[must_use]
pub fn undeclared(directories: &oath_extensions::ExtensionDirectories) -> Vec<EnvironmentFinding> {
    // One that cannot be read is another check's.
    let Ok(declared) = crate::models::read_declarations(directories) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for model in &declared.models {
        let known = declared
            .deployments
            .iter()
            .filter(|deployment| deployment.model == model.name)
            .find_map(|deployment| {
                let known = crate::first_run::known_models::find(
                    deployment.provider,
                    &deployment.provider_model,
                )?;
                Some((deployment, known))
            });
        let Some((deployment, known)) = known else {
            continue;
        };
        let more: Vec<String> = known
            .modalities
            .iter()
            .filter(|modality| !model.modalities.contains(modality))
            .filter_map(|modality| Some(serde_json::to_value(modality).ok()?.as_str()?.to_owned()))
            .collect();
        if more.is_empty() {
            continue;
        }
        found.push(EnvironmentFinding::new(
            FindingKind::ModelTakesMore,
            format!("model {}", model.name),
            format!(
                "`{}` reads {} as its provider's pages say, and its entry in models.toml does \
                 not, so it is given no such file as itself",
                deployment.provider_model,
                more.join(", ")
            ),
            Some(format!(
                "add {} to `modalities` of [models.{}], then `oath model probe {}`",
                more.iter()
                    .map(|more| format!("\"{more}\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                model.name,
                deployment.name
            )),
        ));
    }
    found
}

/// Why the person's agents have no browser by `settings`, `[browser]`'s, or have one that gives them
/// no files, `browser_unready`, information: nothing where one is there and whole, or where the
/// person has none run.
#[must_use]
pub fn browser(settings: &crate::browsers::BrowserSettings) -> Option<EnvironmentFinding> {
    if settings.max == 0 {
        return None;
    }
    let why = match oath_execution::browser::Browser::find(settings.executable.as_deref()) {
        Ok(browser) if browser.gives_files() => return None,
        Ok(browser) => {
            return Some(EnvironmentFinding::new(
                FindingKind::BrowserUnready,
                "browser",
                format!(
                    "your agents have {}, which gives them none of the files a page offers for \
                     download; everything else of a page works",
                    browser.label
                ),
                Some(
                    "install Chromium with your system's packages, which is then the one they have"
                        .to_owned(),
                ),
            ));
        }
        Err(why) => why,
    };
    Some(EnvironmentFinding::new(
        FindingKind::BrowserUnready,
        "browser",
        format!("{why}, so your agents open no page and see none they build"),
        Some(match &settings.executable {
            Some(_) => "name one that is there as `[browser] executable`, or leave it out for the \
                        first found"
                .to_owned(),
            None => "install Chromium with your system's packages, or set `[browser] max = 0` if \
                     you want none"
                .to_owned(),
        }),
    ))
}

/// A browser by `settings`, `[browser]`'s, that is there and that this system holds from making the
/// sandbox of its own it does not start without, `browser_unready`: known without starting one.
pub async fn browser_held(
    settings: &crate::browsers::BrowserSettings,
) -> Option<EnvironmentFinding> {
    use crate::browsers::{Browser, BrowserStanding, allow, browser_standing};
    let browser = (settings.max > 0)
        .then(|| Browser::find(settings.executable.as_deref()).ok())
        .flatten()?;
    (browser_standing().await == Ok(BrowserStanding::Held)).then(|| {
        EnvironmentFinding::new(
            FindingKind::BrowserUnready,
            "browser",
            format!(
                "{} is there and does not start for your agents: {}",
                browser.label,
                allow::HELD
            ),
            Some(allow::TO_LET_IT.to_owned()),
        )
    })
}

/// Why a browser by `config` would not start as an agent's does, `browser_unready`: one is started
/// for real, by a host of its own whose every record is in a folder that goes with it. Nothing
/// where it starts and keeps its own sandbox, and nothing said twice where there is none. Asked
/// where [`browser_held`] found nothing.
pub async fn browser_starts(config: crate::RuntimeConfig) -> Option<EnvironmentFinding> {
    if config.held.now().browser.max == 0
        || oath_execution::browser::Browser::find(config.held.now().browser.executable.as_deref())
            .is_err()
    {
        return None;
    }
    let why = tried(config).await.err()?;
    let no_sandbox = why.contains(oath_execution::browser::NO_SANDBOX_OF_ITS_OWN);
    let is_let = no_sandbox
        && crate::browsers::browser_standing().await == Ok(crate::browsers::BrowserStanding::Let);
    Some(EnvironmentFinding::new(
        FindingKind::BrowserUnready,
        "browser",
        format!("one is there and does not start for your agents: {why}"),
        Some(
            if is_let {
                "name the browser's own program as `[browser] executable`, and not one that starts \
                 it: this system lets what is named there make a sandbox, and nothing that it starts"
            } else if no_sandbox {
                "let a program in a sandbox make user namespaces of its own, which a browser keeps \
                 each page in: the kernel's settings (`user.max_user_namespaces`) or a rule of \
                 this system's keep it from that"
            } else {
                "update it, or name another as `[browser] executable`: one made for a newer system \
                 than this, as a snap or a Flatpak may be, does not start with this one's libraries"
            }
            .to_owned(),
        ),
    ))
}

/// The sign-ins of `sites` that cannot be read, `browser_unready`: how many, and never which, since
/// what doctor says is made to be shown to others.
#[must_use]
pub fn site_sign_ins(sites: &crate::browsers::Sites) -> Option<EnvironmentFinding> {
    let all = sites.list().ok()?;
    let unread = all.iter().filter(|one| sites.unread(one).is_some()).count();
    (unread > 0).then(|| {
        EnvironmentFinding::new(
            FindingKind::BrowserUnready,
            "browser",
            format!(
                "{unread} of the {} sites you signed in to for your agents cannot be read, so no \
                 agent is let in there as you",
                all.len()
            ),
            Some(
                "`oath browser sites` says which and why, and `oath browser sign-in` signs in again"
                    .to_owned(),
            ),
        )
    })
}

async fn tried(of: crate::RuntimeConfig) -> Result<(), String> {
    use crate::SessionRuntime as _;
    use oath_store::artifact::LocalCasArtifactStore;
    let said = |error: oath_store::StoreError| error.to_string();
    let folder = std::env::temp_dir().join(format!("oath-doctor-{}", std::process::id()));
    let held = oath_execution::sandbox::shared::Folder::at(folder)
        .map_err(|error| format!("no folder could be made to try it in: {error}"))?;
    let folder = held.path();
    let workspace = folder.join("workspace");
    std::fs::create_dir_all(&workspace).map_err(|error| error.to_string())?;
    // What starts a browser and nothing else of the person's: no cache of theirs is made, and
    // nothing of theirs is read.
    let mut config = crate::RuntimeConfig::new(&workspace, of.model);
    config = config.with_browser(of.held.now().browser.clone());
    config.egress_forwarder = of.egress_forwarder;
    config.landlock_step = of.landlock_step;
    config.landlock_probe = of.landlock_probe;
    let clock = crate::host_clock();
    let store = oath_store::DatabaseConfig::new(folder.join("state.db"));
    let db = Arc::new(oath_store::Database::open(store).map_err(said)?);
    let writer = Arc::new(oath_store::EventWriter::new(
        Arc::clone(&db),
        Arc::clone(&clock),
        64,
    ));
    let kept = LocalCasArtifactStore::open(
        folder.join("artifacts"),
        Arc::clone(&db),
        Arc::clone(&clock),
    )
    .map_err(said)?;
    let state = folder.join("state");
    let config = config
        .with_egress_authority(state.clone())
        .with_state_dir(state);
    let host = crate::InProcessSessionRuntime::new(db, writer, Arc::new(kept), clock, config)
        .map_err(|error| error.to_string())?;
    let tried = host.try_browser().await;
    host.shutdown().await;
    if let Some(root) = oath_execution::egress::default_root() {
        oath_execution::egress::remove_own_directory(&root);
    }
    tried
}

/// That what a person lists for their agents leaves out what lets one answer for oath itself,
/// `settings_unread`, information: nothing where it does not, or where they took it out by name.
#[must_use]
pub fn settings_unread(settings: &crate::settings::DailySettings) -> Option<EnvironmentFinding> {
    const READS: &str = "settings.read";
    let has = |of: &[String]| of.iter().any(|one| one == READS);
    (!has(&settings.granted()) && !has(&settings.grants_without)).then(|| {
        EnvironmentFinding::new(
            FindingKind::SettingsUnread,
            "your agent and oath itself",
            "`[grants] default` lists what your agents may do and not `settings.read`, so yours \
             cannot tell you how oath is set up nor propose a change of it"
                .to_owned(),
            Some(
                "`also = [\"settings.read\"]` beneath `[grants]` in `config.toml`, or \
                 `without = [\"settings.read\"]` where you want it so"
                    .to_owned(),
            ),
        )
    })
}

/// Why nobody would answer a search of the web by `settings`, `[search]`'s, and what
/// `directories`' files declare, `search_unanswered`, information: nothing where somebody
/// would, or where the person turned it off. No key is read and nobody is asked.
#[must_use]
pub fn searching(
    directories: &oath_extensions::ExtensionDirectories,
    settings: &crate::settings::SearchSettings,
) -> Option<EnvironmentFinding> {
    use crate::settings::{SearchBy, SearchService};
    use oath_core::inference::WorkloadClass;
    use oath_extensions::credentials::BindingTarget;
    use oath_inference::search::Searches;
    let why = match settings.by {
        SearchBy::Off => return None,
        SearchBy::Service(SearchService::Searxng) => {
            if settings.address.is_some() {
                return None;
            }
            "`[search] by` is searxng, and `address` does not say where it is".to_owned()
        }
        SearchBy::Service(service) => {
            let name = service.name();
            let bindings = oath_extensions::discover_credentials(directories)
                .credentials
                .bindings;
            let theirs = |target: &BindingTarget| *target == BindingTarget::Search(name.into());
            let found = match &settings.credential {
                Some(named) => bindings.iter().find(|binding| binding.name == *named),
                None => bindings.iter().find(|binding| theirs(&binding.target)),
            };
            match (found, &settings.credential) {
                (Some(binding), _) if theirs(&binding.target) => return None,
                (Some(binding), _) => format!(
                    "`[search] credential` is {}, which is for {} and not for {name}",
                    binding.name,
                    crate::first_run::target_words(&binding.target)
                ),
                (None, Some(named)) => {
                    format!("`[search] credential` is {named}, and credentials.toml has none")
                }
                (None, None) => format!("`[search] by` is {name}, and no key of it is declared"),
            }
        }
        SearchBy::Model => {
            // One that cannot be read is another check's.
            let declared = crate::models::read_declarations(directories).ok()?;
            if declared.deployments.is_empty() {
                return None;
            }
            let plans = crate::models::plan_deployments(&declared, directories);
            let answers = declared.deployments.iter().any(|deployment| {
                let named = deployment.workloads.contains(&WorkloadClass::WebSearch);
                let on_a_plan = plans.contains(&deployment.name);
                match Searches::at(deployment.provider, &deployment.endpoint, on_a_plan) {
                    Searches::Itself => true,
                    Searches::WhereNamed => named,
                    Searches::Never => false,
                }
            });
            if answers {
                return None;
            }
            "no model declared has a search of its provider's, and no service is named".to_owned()
        }
    };
    Some(EnvironmentFinding::new(
        FindingKind::SearchUnanswered,
        "web search",
        format!("{why}, so your agents are given no search of the web"),
        Some("`oath setup --search` chooses who searches, or nobody".to_owned()),
    ))
}

/// What the build cache at `dir` holds, `build_cache_size`, information,
/// when it exists: its bytes on disk and its entries, counted through no link,
/// bounded as the host's walks are; past the bound, or with a directory that
/// cannot be read, "at least". Nothing bounds the cache, and `oath sandbox
/// cache clear` empties it.
#[must_use]
pub fn build_cache_size(dir: &Path) -> Option<EnvironmentFinding> {
    use std::os::unix::fs::MetadataExt as _;
    let top = std::fs::symlink_metadata(dir).ok()?;
    if !top.is_dir() {
        return None;
    }
    let bounds = oath_execution::isolation::walk::Bounds::HOST;
    let deadline = std::time::Instant::now() + bounds.time;
    let (mut bytes, mut entries, mut whole) = (top.blocks() * 512, 0_u64, true);
    let mut pending = vec![dir.to_path_buf()];
    'walk: while let Some(at) = pending.pop() {
        let Ok(listed) = std::fs::read_dir(&at) else {
            whole = false;
            continue;
        };
        for entry in listed {
            if entries >= bounds.entries || std::time::Instant::now() >= deadline {
                whole = false;
                break 'walk;
            }
            let Ok(entry) = entry else {
                whole = false;
                continue;
            };
            let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
                whole = false;
                continue;
            };
            entries += 1;
            bytes = bytes.saturating_add(metadata.blocks() * 512);
            if metadata.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    let mebibytes = bytes.div_ceil(1 << 20);
    let at_least = if whole { "" } else { "at least " };
    Some(EnvironmentFinding::new(
        FindingKind::BuildCacheSize,
        dir.display().to_string(),
        format!(
            "the build cache holds {at_least}{mebibytes} MiB in {at_least}{entries} entries, \
             which nothing bounds"
        ),
        Some("`oath sandbox cache clear` empties it".to_owned()),
    ))
}

/// Each toolchain folder the person declares that a launch would leave
/// out, `toolchain_folder_unbound`, information: `toolchain` judged as a host's
/// start judges it, against `reserved`, and placed as a launch places it, each
/// folder walked for its secret paths by the built-in globs, bounded as a
/// launch's walk is. A program from such a folder is not found in a sandbox, or
/// found without its files, and what it then says does not say why. Reads only:
/// a walk lists a folder.
pub async fn toolchain_unbound(
    toolchain: std::sync::Arc<oath_execution::sandbox::toolchain::Toolchain>,
    reserved: oath_execution::reserved::ReservedDirectories,
) -> Vec<EnvironmentFinding> {
    let placed = tokio::task::spawn_blocking(move || {
        toolchain.place(
            &std::sync::Arc::new(oath_execution::secret_paths::SecretRules::built_in()),
            &reserved,
        )
    })
    .await;
    let Ok(placed) = placed else {
        return vec![EnvironmentFinding::new(
            FindingKind::ToolchainFolderUnbound,
            "the person's toolchain",
            "could not be judged: its walk did not finish".to_owned(),
            None,
        )];
    };
    placed
        .left_out
        .into_iter()
        .map(|(folder, why)| {
            EnvironmentFinding::new(
                FindingKind::ToolchainFolderUnbound,
                folder,
                format!(
                    "no sandbox binds it: {why}; a program from it is not found in a \
                     sandbox, or found without its files"
                ),
                Some(
                    "change it in `[sandbox] toolchains` in config.toml, as the reason says"
                        .to_owned(),
                ),
            )
        })
        .collect()
}

/// What a trivial sandbox's failure, `detail`, is: its user namespace
/// refused, by bubblewrap's words or the kernel's settings, the AppArmor
/// restriction named where it is set; otherwise a sandbox that does not
/// run, for the backend's reason.
fn sandbox_failed(detail: &str, settings: &sandbox::UserNamespaces) -> EnvironmentFinding {
    let detail = one_line(detail);
    let off = settings.turned_off();
    if sandbox::says_user_namespace_refused(&detail) || off.is_some() {
        let (why, fix) = match (settings.apparmor(), off) {
            (_, Some(off)) => (format!("; {off}"), None),
            (Some(apparmor), None) => (format!("; {apparmor}"), None),
            (None, None) => (
                String::new(),
                Some("allow unprivileged user namespaces for bwrap".to_owned()),
            ),
        };
        return EnvironmentFinding::new(
            FindingKind::UserNamespacesRefused,
            "user namespaces",
            format!(
                "a trivial sandbox could not make its user namespace ({detail}){why}: \
                 {NOTHING_RUNS}"
            ),
            fix,
        );
    }
    EnvironmentFinding::new(
        FindingKind::SandboxUnavailable,
        "a trivial sandbox",
        format!("a trivial sandbox did not run ({detail}): {NOTHING_RUNS}"),
        None,
    )
}

/// `text` on one line, its control characters and credentials gone, cut to
/// 400 characters.
fn one_line(text: &str) -> String {
    let text = oath_core::secret::redact(text);
    let mut line: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(400)
        .collect();
    line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    line
}

/// Each configured agent program that could be given no task, and why: found
/// without running one.
#[must_use]
pub fn program_agents(
    directories: &oath_extensions::ExtensionDirectories,
    programs: &crate::config::ProgramAgentsConfig,
) -> Vec<EnvironmentFinding> {
    crate::program_access::configured(directories)
        .iter()
        .flat_map(|(name, config)| {
            crate::program_access::unready(programs, name, config)
                .into_iter()
                .map(move |unready| {
                    EnvironmentFinding::new(
                        FindingKind::ProgramAgentUnready,
                        format!("agent program {name}"),
                        format!("it could be given no task: {}", one_line(&unready.why)),
                        Some(unready.fix),
                    )
                })
        })
        .collect()
}

/// What `--deployments` found: each finding, and each deployment reached
/// or not asked, by name, for the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deployments {
    /// Each deployment that could not be reached, or whose listing does not
    /// name its model.
    pub findings: Vec<EnvironmentFinding>,
    /// Each deployment whose listing named its model.
    pub reached: Vec<String>,
    /// Each deployment not asked, and why: a scripted one, or one on a plan
    /// or a sign-in, which `oath model probe` checks.
    pub not_asked: Vec<(String, String)>,
}

/// Each deployment declared in `directories`' `models.toml`, asked for its
/// provider's model listing with its binding's key, which no provider
/// charges for, and judged reached when the listing names its model; one
/// that could not be asked, or whose listing does not name it, is
/// `deployment_unreachable`, information, in a provider error's terms,
/// naming its endpoint's host alone.
pub async fn deployments(directories: &oath_extensions::ExtensionDirectories) -> Deployments {
    let mut checked = Deployments::default();
    let declared = match crate::models::read_declarations(directories) {
        Ok(declared) => declared,
        Err(error) => {
            checked.findings.push(EnvironmentFinding::new(
                FindingKind::DeploymentUnreachable,
                "models.toml",
                format!("no deployment was asked: {}", one_line(&error.to_string())),
                Some("`oath config validate` says where".to_owned()),
            ));
            return checked;
        }
    };
    for deployment in &declared.deployments {
        if deployment.provider == oath_core::inference::ProviderKind::Scripted {
            checked.not_asked.push((
                deployment.name.clone(),
                "scripted, it serves no listing".to_owned(),
            ));
            continue;
        }
        let target = match crate::first_run::discovery_target(directories, &deployment.name) {
            Ok(target) => target,
            Err(why) => {
                checked
                    .not_asked
                    .push((deployment.name.clone(), one_line(&why)));
                continue;
            }
        };
        let host = oath_inference::error::endpoint_host(&target.endpoint);
        let unreachable = |class, why: String| {
            let at = host
                .as_deref()
                .map_or_else(String::new, |host| format!(" ({host})"));
            EnvironmentFinding::new(
                FindingKind::DeploymentUnreachable,
                format!("deployment {}", deployment.name),
                format!(
                    "{}{at}: {} {why}",
                    deployment.name,
                    oath_inference::error::ErrorClass::as_str(class)
                ),
                Some(oath_inference::error::next_step(
                    class,
                    &deployment.name,
                    &deployment.provider_model,
                    host.as_deref(),
                )),
            )
        };
        let key = match &target.binding {
            None => None,
            Some((name, sources)) => match crate::first_run::resolve_key(name, sources) {
                Ok(key) => Some(key),
                Err(error) => {
                    checked.findings.push(unreachable(
                        oath_inference::error::ErrorClass::Authentication,
                        one_line(&error.to_string()),
                    ));
                    continue;
                }
            },
        };
        // A cloud's name of a model says where it runs too: the model is the same.
        let at_a_cloud = oath_inference::places::cloud(&target.endpoint).is_some();
        let own = |id: &str| oath_inference::places::own_name(target.provider, id);
        match crate::first_run::list_models(&target, key.as_ref()).await {
            Ok(listing) => {
                let served = listing.models.iter().find(|listed| {
                    listed.id == deployment.provider_model
                        || at_a_cloud && own(&listed.id) == own(&deployment.provider_model)
                });
                if let Some(listed) = served {
                    checked.reached.push(deployment.name.clone());
                    let mut listed = listed.clone();
                    // As it stands: a check loads no model.
                    crate::first_run::served_window(
                        &target.endpoint,
                        key.as_ref(),
                        target.local_network,
                        false,
                        &mut listed,
                    )
                    .await;
                    let declared = declared
                        .models
                        .iter()
                        .find(|model| model.name == deployment.model)
                        .map(|model| model.context_limit);
                    if let (Some(server), Some(reads), Some(declared)) =
                        (listed.server, listed.context_limit, declared)
                        && reads < declared
                    {
                        checked.findings.push(EnvironmentFinding::new(
                            FindingKind::WindowServedShorter,
                            format!("deployment {}", deployment.name),
                            format!(
                                "{}: its server reads {reads} tokens of {} at once, and \
                                 models.toml says {declared}",
                                deployment.name,
                                one_line(&deployment.provider_model)
                            ),
                            Some(format!(
                                "{}, or set the model's `context_limit` to {reads}",
                                server.to_read_more()
                            )),
                        ));
                    }
                    if let Some(leaving) = &listed.leaving {
                        checked.findings.push(EnvironmentFinding::new(
                            FindingKind::ModelLeaving,
                            format!("deployment {}", deployment.name),
                            format!(
                                "{} serves {}: {}",
                                deployment.name,
                                one_line(&deployment.provider_model),
                                leaving.said()
                            ),
                            Some(
                                "`oath model add` declares another, and `[routing]` or a pin \
                                 chooses it"
                                    .to_owned(),
                            ),
                        ));
                    }
                } else if at_a_cloud {
                    // Amazon lists its own names, and an account may have others.
                    checked.not_asked.push((
                        deployment.name.clone(),
                        format!(
                            "the cloud it is at does not list `{}`, which may be a name of your \
                             account's; `oath model probe {}` checks it",
                            one_line(&deployment.provider_model),
                            deployment.name
                        ),
                    ));
                } else {
                    checked.findings.push(unreachable(
                        oath_inference::error::ErrorClass::NotFound,
                        format!(
                            "its provider's listing of {} model(s) does not name `{}`",
                            listing.models.len(),
                            one_line(&deployment.provider_model)
                        ),
                    ));
                }
            }
            Err(oath_inference::discovery::DiscoveryError::ListsNone) => {
                checked.not_asked.push((
                    deployment.name.clone(),
                    format!(
                        "the cloud it is at lists no models; `oath model probe {}` checks it",
                        deployment.name
                    ),
                ));
            }
            Err(error) => {
                let (class, why) = listing_failure(&error);
                checked.findings.push(unreachable(class, why));
            }
        }
    }
    checked
}

/// A listing's failure as a provider error's class and its words, naming no
/// address: the class its status or its transport would be given on a
/// call.
fn listing_failure(
    error: &oath_inference::discovery::DiscoveryError,
) -> (oath_inference::error::ErrorClass, String) {
    use oath_inference::discovery::DiscoveryError;
    use oath_inference::error::ErrorClass;
    match error {
        DiscoveryError::Endpoint(why) => (ErrorClass::InvalidRequest, one_line(why)),
        DiscoveryError::ListsNone => (ErrorClass::InvalidRequest, error.to_string()),
        DiscoveryError::Transport { detail, .. } => {
            let class = if detail.contains("timed out") {
                ErrorClass::Timeout
            } else {
                ErrorClass::Network
            };
            (
                class,
                format!("its listing could not be asked: {}", one_line(detail)),
            )
        }
        DiscoveryError::Refused { status, .. } => {
            let class = match status {
                401 => ErrorClass::Authentication,
                402 => ErrorClass::Billing,
                403 => ErrorClass::Authorization,
                404 => ErrorClass::NotFound,
                429 => ErrorClass::RateLimit,
                500..=599 => ErrorClass::ProviderInternal,
                _ => ErrorClass::InvalidRequest,
            };
            (class, format!("its listing was answered {status}"))
        }
        DiscoveryError::Malformed { detail, .. } => (
            ErrorClass::Unknown,
            format!("its listing was not a list of models: {}", one_line(detail)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A list of what an agent may do that leaves out reading oath's settings is said, since nobody
    // means to; one that says so by name is left as it is.
    #[test]
    fn a_list_that_leaves_out_oaths_own_settings_is_said_and_a_choice_is_not() {
        let said = |default: Option<&str>, also: &str, without: &str| {
            let words = |all: &str| all.split_whitespace().map(str::to_owned).collect();
            let settings = crate::settings::DailySettings {
                grants: default.map(words),
                grants_also: words(also),
                grants_without: words(without),
                ..crate::settings::DailySettings::default()
            };
            settings_unread(&settings).is_some()
        };
        assert!(!said(None, "", ""));
        assert!(said(Some("filesystem.read"), "", ""));
        assert!(!said(Some("filesystem.read"), "settings.read", ""));
        assert!(!said(Some("filesystem.read"), "", "settings.read"));
        assert!(!said(None, "", "settings.read"));
    }

    /// A host laid out under a temporary root, with a probe standing in for
    /// the backend's.
    struct Laid {
        root: tempfile::TempDir,
        cgroup: Result<(), String>,
        sandbox: Result<(), String>,
        keyring: Result<(), String>,
        cover: Result<(), String>,
        tried: std::sync::atomic::AtomicBool,
    }

    impl Laid {
        /// Everything a sandbox needs, under a temporary root.
        fn whole() -> Self {
            let laid = Self {
                root: tempfile::tempdir().unwrap(),
                cgroup: Ok(()),
                sandbox: Ok(()),
                keyring: Ok(()),
                cover: Ok(()),
                tried: std::sync::atomic::AtomicBool::new(false),
            };
            for program in [
                "/usr/bin/bwrap",
                "/bin/sh",
                "/usr/bin/prlimit",
                "/usr/bin/uv",
                "/usr/bin/libreoffice",
                "/usr/bin/ffmpeg",
                "/usr/bin/tesseract",
                "/usr/bin/heif-dec",
            ] {
                laid.place(program, "");
            }
            laid
        }

        fn place(&self, path: &str, text: &str) {
            let at = self.root.path().join(path.trim_start_matches('/'));
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        }

        fn remove(&self, path: &str) {
            std::fs::remove_file(self.root.path().join(path.trim_start_matches('/'))).unwrap();
        }
    }

    #[async_trait]
    impl Machine for Laid {
        fn root(&self) -> &Path {
            self.root.path()
        }
        fn cgroup(&self) -> Result<(), String> {
            self.cgroup.clone()
        }
        async fn trivial_sandbox(&self) -> Result<(), String> {
            self.tried.store(true, std::sync::atomic::Ordering::SeqCst);
            self.sandbox.clone()
        }
        async fn cover_laid_again(&self) -> Result<(), String> {
            self.cover.clone()
        }
        fn keyring(&self) -> Result<(), String> {
            self.keyring.clone()
        }
        fn build_cache(&self) -> Option<PathBuf> {
            Some(self.root.path().join("cache/oath/build-cache"))
        }
    }

    // The build cache's size is information, reported when the cache exists and
    // with its bytes and entries counted through no link; a host with none
    // reports nothing.
    #[test]
    fn the_build_caches_size_is_information_counted_through_no_link() {
        let laid = Laid::whole();
        assert!(checked(&laid).is_empty(), "no cache, nothing said");
        let cache = laid.root.path().join("cache/oath/build-cache");
        std::fs::create_dir_all(cache.join("cargo/registry")).unwrap();
        std::fs::write(cache.join("cargo/registry/crate"), vec![7_u8; 3 << 20]).unwrap();
        let outside = laid.root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("big"), vec![7_u8; 9 << 20]).unwrap();
        std::os::unix::fs::symlink(&outside, cache.join("link")).unwrap();
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["build_cache_size"], "{found:?}");
        assert_eq!(found[0].weight(), Weight::Information);
        assert!(
            found[0].detail.contains(" in 4 entries"),
            "{}",
            found[0].detail
        );
        let mebibytes: u64 = found[0]
            .detail
            .split(" MiB")
            .next()
            .and_then(|d| d.rsplit(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap();
        assert!((3..9).contains(&mebibytes), "{}", found[0].detail);
        assert!(
            found[0]
                .fix
                .as_deref()
                .unwrap()
                .contains("oath sandbox cache clear")
        );
    }

    fn kinds(found: &[EnvironmentFinding]) -> Vec<&'static str> {
        found.iter().map(|f| f.kind.label()).collect()
    }

    fn checked(laid: &Laid) -> Vec<EnvironmentFinding> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(check(laid, None))
    }

    // A host with everything a sandbox needs, and a trivial sandbox that runs,
    // has nothing to report.
    #[test]
    fn a_whole_host_has_nothing_to_report_and_its_sandbox_was_tried() {
        let laid = Laid::whole();
        assert!(checked(&laid).is_empty());
        assert!(laid.tried.load(std::sync::atomic::Ordering::SeqCst));
    }

    // A host whose sandboxes run and that cannot put back what hides a secret
    // in one says what that costs, and that nothing is left uncovered.
    #[test]
    fn a_host_that_cannot_hide_a_saved_secret_again_says_what_that_ends() {
        let laid = Laid {
            cover: Err("entering the sandbox: Permission denied".to_owned()),
            ..Laid::whole()
        };
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["cover_not_laid_again"], "{found:?}");
        assert_eq!(found[0].weight(), Weight::Information);
        for said in ["Permission denied", "nothing is left uncovered", "is ended"] {
            assert!(found[0].detail.contains(said), "{}", found[0].detail);
        }
    }

    // `bwrap` absent from the system directories of a host laid out under a
    // temporary root is `sandbox_unavailable`, a defect saying nothing will run
    // and how to install it, and no sandbox is tried without it.
    #[test]
    fn bwrap_absent_from_the_system_directories_is_a_sandbox_unavailable() {
        let laid = Laid::whole();
        laid.remove("/usr/bin/bwrap");
        // One on a person's PATH is not one the host would launch.
        laid.place("/home/me/.local/bin/bwrap", "");
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["sandbox_unavailable"], "{found:?}");
        assert_eq!(found[0].weight(), Weight::Defect);
        assert!(found[0].detail.contains(NOTHING_RUNS), "{found:?}");
        assert!(found[0].fix.as_deref().unwrap().contains("bubblewrap"));
        assert!(!laid.tried.load(std::sync::atomic::Ordering::SeqCst));

        let laid = Laid::whole();
        laid.remove("/bin/sh");
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["sandbox_unavailable"], "{found:?}");
        assert_eq!(found[0].subject, "/bin/sh");
        assert!(!laid.tried.load(std::sync::atomic::Ordering::SeqCst));
    }

    // A trivial sandbox refused its user namespace is reported as
    // `user_namespaces_refused`, distinct from a sandbox that fails for another
    // reason, the kernel's AppArmor restriction and its fix named where it is
    // set.
    #[test]
    fn a_refused_user_namespace_is_reported_distinctly_and_names_apparmor() {
        let mut laid = Laid::whole();
        laid.sandbox = Err("exit status: 1: bwrap: setting up uid map: Permission denied".into());
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["user_namespaces_refused"], "{found:?}");
        assert_eq!(found[0].weight(), Weight::Defect);
        assert!(!found[0].detail.contains("AppArmor"), "{found:?}");

        laid.place(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "1\n",
        );
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["user_namespaces_refused"], "{found:?}");
        assert!(
            found[0]
                .detail
                .contains("kernel.apparmor_restrict_unprivileged_userns = 1"),
            "{found:?}"
        );

        // Its words are one line, and hold no credential.
        laid.sandbox = Err(format!(
            "bwrap: setting up uid map:\nPermission denied sk-ant-api03-{}",
            "Z".repeat(40)
        ));
        let found = checked(&laid);
        assert!(!found[0].detail.contains("ZZZZZZZZZZ"), "{found:?}");
        assert!(!found[0].detail.contains('\n'), "{found:?}");

        // Any other failure of the trivial sandbox is not a namespace's.
        laid.sandbox = Err("exit status: 1: bwrap: Can't mount proc on /newroot/proc".into());
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["sandbox_unavailable"], "{found:?}");
        assert!(found[0].detail.contains("Can't mount proc"), "{found:?}");
    }

    // With nothing to launch a sandbox with, the kernel's own settings still
    // say a user namespace would be refused.
    #[test]
    fn the_kernels_settings_alone_say_user_namespaces_are_refused() {
        let mut laid = Laid::whole();
        laid.cgroup = Err("no systemd user manager".into());
        laid.place("/proc/sys/kernel/unprivileged_userns_clone", "0\n");
        let found = checked(&laid);
        assert_eq!(
            kinds(&found),
            ["cgroup_unavailable", "user_namespaces_refused"],
            "{found:?}"
        );
        assert!(found[0].detail.contains("no systemd user manager"));
        assert!(found[1].detail.contains("unprivileged_userns_clone = 0"));
        assert!(!laid.tried.load(std::sync::atomic::Ordering::SeqCst));
        // And a sandbox that fails beside the setting is the setting's.
        laid.cgroup = Ok(());
        laid.sandbox = Err("exit status: 1: something else".into());
        assert_eq!(kinds(&checked(&laid)), ["user_namespaces_refused"]);
    }

    // Each missing part is its own finding, each weighed as the closed list
    // says: `prlimit` and a cgroup defects, `uv` and the keyring information.
    #[test]
    fn each_missing_part_is_its_own_finding_weighed_as_the_list_says() {
        let mut laid = Laid::whole();
        laid.remove("/usr/bin/prlimit");
        laid.remove("/usr/bin/uv");
        laid.cgroup = Err("the host's own cgroup is not delegated to it".into());
        laid.keyring = Err("no session bus: DBUS_SESSION_BUS_ADDRESS is not set".into());
        let found = checked(&laid);
        assert_eq!(
            kinds(&found),
            [
                "prlimit_missing",
                "cgroup_unavailable",
                "uv_missing",
                "keyring_unreachable"
            ],
            "{found:?}"
        );
        let weights: Vec<Weight> = found.iter().map(EnvironmentFinding::weight).collect();
        assert_eq!(
            weights,
            [
                Weight::Defect,
                Weight::Defect,
                Weight::Information,
                Weight::Information
            ]
        );
        assert!(
            found[3]
                .detail
                .contains("DBUS_SESSION_BUS_ADDRESS is not set")
        );
        assert!(found[3].detail.contains("protected file"));
        assert!(!laid.tried.load(std::sync::atomic::Ordering::SeqCst));
        // `uv` in another system directory is found.
        laid.place("/usr/local/bin/uv", "");
        assert!(!kinds(&checked(&laid)).contains(&"uv_missing"));
    }

    // What only another program could show of a file is said, each with what it would, and
    // nothing of one that is there.
    #[test]
    fn a_program_a_file_would_be_read_with_is_said_to_be_missing() {
        let laid = Laid::whole();
        assert!(!kinds(&checked(&laid)).contains(&"file_program_missing"));
        laid.remove("/usr/bin/tesseract");
        laid.remove("/usr/bin/libreoffice");
        let found = checked(&laid);
        assert_eq!(kinds(&found), ["file_program_missing"]);
        assert_eq!(found[0].weight(), Weight::Information);
        assert!(found[0].detail.contains("`soffice`: how the pages"));
        assert!(found[0].detail.contains("`tesseract`: the words of a scan"));
        assert!(!found[0].detail.contains("ffmpeg"));
        assert_eq!(
            found[0].fix.as_deref(),
            Some("install what you want of libreoffice, tesseract from the system's packages")
        );
    }

    // A model whose entry was written before oath could send it a document is said to read
    // more than it says, with what to add; one that says all of it is not, nor one no page
    // was read of.
    #[test]
    fn a_model_that_reads_more_than_its_entry_says_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let write = |modalities: &str, model: &str| {
            std::fs::write(
                dir.path().join("models.toml"),
                format!(
                    "schema_version = 1\n[models.mine]\nfamily = \"claude\"\nversion = \"5\"\n\
                     context_limit = 1000000\noutput_limit = 128000\n\
                     modalities = [{modalities}]\n\
                     [deployments.work]\nmodel = \"mine\"\nprovider = \"anthropic\"\n\
                     provider_model = \"{model}\"\ncredential = \"key\"\n"
                ),
            )
            .unwrap();
            undeclared(&oath_extensions::ExtensionDirectories {
                system: None,
                user: Some(dir.path().to_owned()),
                project: false,
            })
        };
        let found = write("\"TEXT\", \"IMAGE\"", "claude-opus-5-5");
        assert_eq!(kinds(&found), ["model_takes_more"]);
        assert_eq!(found[0].weight(), Weight::Information);
        assert_eq!(found[0].subject, "model mine");
        assert_eq!(
            found[0].fix.as_deref(),
            Some("add \"DOCUMENT\" to `modalities` of [models.mine], then `oath model probe work`")
        );
        assert!(write("\"TEXT\", \"IMAGE\", \"DOCUMENT\"", "claude-opus-5-5").is_empty());
        assert!(write("\"TEXT\"", "a-model-of-theirs").is_empty());
    }

    // A browser named that is not there is said, and nothing where the person wants none.
    #[test]
    fn a_browser_that_is_not_there_is_said() {
        let named = crate::browsers::BrowserSettings {
            executable: Some("/nowhere/chromium".into()),
            ..crate::browsers::BrowserSettings::default()
        };
        let said = browser(&named).unwrap();
        assert!(said.detail.contains("/nowhere/chromium"), "{}", said.detail);
        assert!(browser(&crate::browsers::BrowserSettings { max: 0, ..named }).is_none());
    }

    // Whoever is named to search and cannot be asked is said, and what puts it right; and so is
    // nobody at all, unless the person wants nobody.
    #[test]
    fn a_search_nobody_would_answer_is_said() {
        use crate::settings::{SearchBy, SearchService, SearchSettings};
        let dir = tempfile::tempdir().unwrap();
        let model = |provider: &str, more: &str| {
            format!(
                "schema_version = 1\n[models.m]\nfamily = \"m\"\nversion = \"5\"\n\
                 context_limit = 1000000\noutput_limit = 128000\n\
                 [deployments.work]\nmodel = \"m\"\nprovider = \"{provider}\"\n\
                 provider_model = \"m\"\n{more}"
            )
        };
        let says = |models: &str, credentials: &str, settings: SearchSettings| {
            std::fs::write(dir.path().join("models.toml"), models).unwrap();
            let text = format!("schema_version = 1\n{credentials}");
            std::fs::write(dir.path().join("credentials.toml"), text).unwrap();
            let directories = oath_extensions::ExtensionDirectories {
                system: None,
                user: Some(dir.path().to_owned()),
                project: false,
            };
            searching(&directories, &settings).map(|found| found.detail)
        };
        let by = |by: SearchBy| SearchSettings {
            by,
            ..SearchSettings::default()
        };
        let claude = model("anthropic", "credential = \"key\"\n");
        let own = model(
            "openai_compatible",
            "endpoint = \"http://127.0.0.1:1/v1/chat/completions\"\n",
        );
        assert_eq!(says(&claude, "", by(SearchBy::Model)), None);
        let nobody = says(&own, "", by(SearchBy::Model)).unwrap();
        assert!(nobody.contains("no model declared"), "{nobody}");
        assert_eq!(says(&own, "", by(SearchBy::Off)), None);
        let tavily = || by(SearchBy::Service(SearchService::Tavily));
        let no_key = says(&own, "", tavily()).unwrap();
        assert!(no_key.contains("no key of it"), "{no_key}");
        let key = "[credentials.t]\nsearch = \"tavily\"\nenvironment = \"T\"\n";
        assert_eq!(says(&own, key, tavily()), None);
        let exa = "[credentials.t]\nsearch = \"exa\"\nenvironment = \"T\"\n";
        let named = SearchSettings {
            credential: Some("t".into()),
            ..tavily()
        };
        let anothers = says(&own, exa, named).unwrap();
        assert!(anothers.contains("searching with exa"), "{anothers}");
        let nowhere = says(&own, "", by(SearchBy::Service(SearchService::Searxng)));
        assert!(nowhere.unwrap().contains("`address`"));
    }

    // A runtime directory whose socket path is past what a Unix socket's path
    // holds is reported, a defect, with its length and the fix; one within it
    // is not.
    #[test]
    fn a_long_runtime_directory_is_reported_with_its_length() {
        let laid = Laid::whole();
        let long = PathBuf::from(format!("/run/user/1000/{}/oath/oath.sock", "d".repeat(100)));
        let short = PathBuf::from("/run/user/1000/oath/oath.sock");
        let run = |path: &Path, max| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(check(&laid, Some(Socket { path, max })))
        };
        let found = run(&long, 107);
        assert_eq!(kinds(&found), ["socket_path_too_long"], "{found:?}");
        assert_eq!(found[0].weight(), Weight::Defect);
        let length = long.as_os_str().len();
        assert!(found[0].detail.contains(&format!("{length} bytes")));
        assert!(found[0].fix.as_deref().unwrap().contains("XDG_RUNTIME_DIR"));
        assert!(run(&short, 107).is_empty());
        let exactly = PathBuf::from(format!("/{}", "s".repeat(106)));
        assert!(run(&exactly, 107).is_empty(), "107 bytes fit");
    }

    #[test]
    fn a_listings_failure_is_classed_as_a_calls_would_be() {
        use oath_inference::discovery::DiscoveryError;
        use oath_inference::error::ErrorClass;
        let refused = |status| DiscoveryError::Refused {
            url: "https://h/v1/models".into(),
            status,
        };
        for (status, class) in [
            (401, ErrorClass::Authentication),
            (402, ErrorClass::Billing),
            (403, ErrorClass::Authorization),
            (404, ErrorClass::NotFound),
            (429, ErrorClass::RateLimit),
            (503, ErrorClass::ProviderInternal),
        ] {
            let (got, why) = listing_failure(&refused(status));
            assert_eq!(got, class, "{status}");
            assert!(!why.contains("https://h"), "no address: {why}");
        }
        let (class, why) = listing_failure(&DiscoveryError::Transport {
            url: "http://127.0.0.1:9/v1/models".into(),
            detail: "the connection was refused".into(),
        });
        assert_eq!(class, ErrorClass::Network);
        assert!(!why.contains("127.0.0.1"), "{why}");
    }
}

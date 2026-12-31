//! `oath doctor`'s machine checks, beside a serving daemon or without one.
//!
//! The checks themselves are [`oath_runtime::doctor::environment`]'s; here
//! are the two only a client of the daemon can make, the daemon's replaced
//! executable and its changed configuration, `--deployments` and `--run`,
//! the report, and `--redact`. Nothing here writes: no store is opened, no
//! lock taken, no daemon started, no event recorded.

use std::path::{Path, PathBuf};

use oath_protocol::command::{Request, Response};
use oath_protocol::dto::{ConfigFileEntry, ConfigFileState, ConfigLayer};
use oath_protocol::transport::Endpoint;
use oath_runtime::doctor::environment::{self, Deployments, EnvironmentFinding, Ran};
use oath_runtime::program_access::Standing;
use oath_store::doctor::{FindingKind, Weight};

use crate::Cli;

/// The most programs one `--run` names.
///
/// **Provisional**: more than a person's toolchain holds, few enough that
/// the sandboxes they run in end in seconds.
pub(crate) const MOST_PROGRAMS: usize = 16;

/// What the machine's checks found.
#[derive(Debug, Default)]
pub(super) struct Machine {
    pub(super) findings: Vec<EnvironmentFinding>,
    /// `--deployments`'s, when asked.
    pub(super) deployments: Option<Deployments>,
    /// `--run`'s, in the order named.
    pub(super) ran: Vec<(String, Ran)>,
    /// `--agents`': how each configured agent program stands, by its name, or
    /// why it could not say.
    pub(super) agents: Vec<(String, Result<Standing, String>)>,
}

impl Machine {
    pub(super) fn weighed(&self, weight: Weight) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.weight() == weight)
            .count()
    }

    /// Whether it fails the check: a defect, or a program `--run` named
    /// that did not run.
    pub(super) fn fails(&self) -> bool {
        self.weighed(Weight::Defect) > 0
            || self.ran.iter().any(|(_, ran)| !matches!(ran, Ran::Ran(_)))
            || self.agents.iter().any(|(_, asked)| asked.is_err())
    }
}

/// Every machine check: the runtime's, then the serving daemon's, then
/// `--deployments`' and `--run`'s.
pub(super) fn look(cli: &Cli, args: &super::DoctorArgs, serving: Option<&Endpoint>) -> Machine {
    let socket = socket_path(cli);
    let mut machine = Machine::default();
    let checked = crate::block_on_multi(async {
        let found = environment::check(
            &environment::ThisMachine,
            socket.as_deref().map(|path| environment::Socket {
                path,
                max: oath_daemon::server::SOCKET_PATH_MAX,
            }),
        )
        .await;
        let mut found = found;
        let directories = oath_runtime::extensions::ExtensionDirectories::host();
        found.extend(environment::credential_sources(&directories));
        found.extend(environment::undeclared(&directories));
        let settings = &crate::config_in_effect().settings;
        found.extend(environment::searching(&directories, &settings.search));
        found.extend(environment::browser(&settings.browser));
        if !args.quick
            && let Ok(config) = crate::runtime_config(
                std::path::Path::new("/"),
                oath_runtime::ModelSource::Scripted {
                    script: "{\"turns\":[]}".to_owned(),
                },
                &[],
            )
        {
            found.extend(environment::browser_starts(config).await);
        }
        if !args.quick
            && let Some(sites) = oath_runtime::browsers::Sites::installed()
        {
            found.extend(environment::site_sign_ins(&sites));
        }
        let programs = oath_runtime::HostExecutable::own()
            .ok()
            .and_then(oath_runtime::ProgramAgentsConfig::installed);
        if let Some(programs) = &programs {
            found.extend(environment::program_agents(
                &oath_runtime::extensions::ExtensionDirectories::host(),
                programs,
            ));
        }
        let mut agents = Vec::new();
        if args.agents {
            let access = crate::program_sign_in::access();
            for (name, config) in crate::program_sign_in::every() {
                let asked = match &access {
                    Ok(access) => access
                        .standing(&name, &config)
                        .await
                        .map_err(|error| error.to_string()),
                    Err(error) => Err(error.to_string()),
                };
                agents.push((name, asked));
            }
        }
        let deployments = if args.deployments {
            Some(
                environment::deployments(&oath_runtime::extensions::ExtensionDirectories::host())
                    .await,
            )
        } else {
            None
        };
        // The person's toolchain, judged as a host's start judges it: its
        // folders and `PATH`, and not its build cache, which a host's start
        // makes and doctor, which writes nothing, does not. Each folder a
        // launch would leave out is reported, and each program `--run` names
        // runs with the rest laid over its sandbox.
        let mut toolchain = crate::toolchain_in_effect();
        toolchain.declaration.cache = false;
        let declared = !toolchain.declaration.is_empty();
        let reserved = oath_runtime::roots::reserved_on_host(
            crate::paths::data_dir(cli.data_dir.clone()),
            crate::accounts::state_root(),
            toolchain.cache.clone(),
        );
        let toolchain = (declared || !args.run.is_empty())
            .then(|| std::sync::Arc::new(toolchain.judge(&reserved)));
        if declared && let Some(toolchain) = &toolchain {
            found.extend(
                environment::toolchain_unbound(std::sync::Arc::clone(toolchain), reserved).await,
            );
        }
        let mut ran = Vec::new();
        for program in &args.run {
            ran.push((
                program.clone(),
                environment::run(program, toolchain.clone()).await,
            ));
        }
        Ok((found, deployments, ran, agents))
    });
    match checked {
        Ok((found, deployments, ran, agents)) => {
            machine.agents = agents;
            machine.findings = found;
            machine.deployments = deployments;
            machine.ran = ran;
        }
        // No runtime to ask with is a failure to look, said as a defect
        // rather than as nothing found.
        Err(error) => machine.findings.push(EnvironmentFinding::new(
            FindingKind::SandboxUnavailable,
            "the machine's checks",
            format!("could not be run: {error}"),
            None,
        )),
    }
    if let Some(endpoint) = serving {
        machine.findings.extend(daemon_findings(cli, endpoint));
    }
    if let Some(deployments) = &machine.deployments {
        machine
            .findings
            .extend(deployments.findings.iter().cloned());
    }
    machine
}

/// The client socket a daemon serving this data directory binds: the one
/// `--socket` names, or the default.
fn socket_path(cli: &Cli) -> Option<PathBuf> {
    if let Some(path) = &cli.socket {
        return Some(path.clone());
    }
    match crate::default_endpoint(cli).ok()? {
        Endpoint::UnixSocket(path) => Some(path),
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

/// What a serving daemon says of itself that a restart would change: the
/// executable it started from replaced on disk, by the record it keeps in
/// its host lock, and each configuration file it read at its start that
/// changed since, by its own inspection's digests.
fn daemon_findings(cli: &Cli, endpoint: &Endpoint) -> Vec<EnvironmentFinding> {
    let mut found = Vec::new();
    if let Some(data_dir) = oath_store::paths::data_dir(cli.data_dir.clone())
        && let Some(record) = oath_daemon::HostRecord::read(&data_dir)
            .filter(|record| record.role == oath_daemon::HostRole::Daemon && record.is_running())
    {
        found.extend(executable_replaced(
            &record,
            std::fs::metadata(&record.executable).ok().as_ref(),
        ));
    }
    let request = Request::ConfigInspect(oath_protocol::command::ConfigInspectParams {});
    match crate::call_daemon(endpoint, request) {
        Ok(Response::ConfigInspect(result)) => {
            found.extend(configuration_changed(&result.files, digest_now));
        }
        // Not asked is not changed: said, so a person knows nothing was
        // compared.
        Ok(_) | Err(_) => found.push(EnvironmentFinding::new(
            FindingKind::ConfigurationChanged,
            "the daemon's configuration",
            "the serving daemon did not say what it read at its start, so nothing could be \
             compared",
            Some("`oath daemon restart` reads every file again".to_owned()),
        )),
    }
    found
}

/// `executable_replaced`, where the file the daemon's record names is not
/// the one it started from, by device, inode and size, or is gone; `now` is
/// that file's metadata, `None` when it cannot be read. The record's own
/// rule, [`oath_daemon::HostRecord::executable_replaced_by`], which `oath
/// status` and the daemon's notice use: a change of the change time alone,
/// a hard link made or a `chmod`, is no replacement.
pub(super) fn executable_replaced(
    record: &oath_daemon::HostRecord,
    now: Option<&std::fs::Metadata>,
) -> Option<EnvironmentFinding> {
    if !record.executable_replaced_by(now) {
        return None;
    }
    let what = if now.is_some() {
        "was replaced"
    } else {
        "is gone"
    };
    Some(EnvironmentFinding::new(
        FindingKind::ExecutableReplaced,
        record.executable.display().to_string(),
        format!(
            "the oath on disk is not the one running: the file the daemon (pid {}) started \
             from {what} since its start; its sandboxes keep running the build it is",
            record.pid
        ),
        Some("restart to use it: `oath daemon restart`".to_owned()),
    ))
}

/// The digest of `path`'s bytes now, as the daemon's inspection digests
/// them, `None` where they cannot be read.
fn digest_now(path: &Path) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|bytes| oath_store::artifact::content_digest(&bytes).to_string())
}

/// `configuration_changed` for each file the daemon looked for at its
/// start that it says changed since, or whose bytes now differ from those
/// it read, by `digest`, or that appeared or disappeared since: either
/// account is enough, the daemon's own, which it looks for at its interval,
/// or this one, made now. One it read but could not digest is compared by
/// whether it is there.
pub(super) fn configuration_changed(
    files: &[ConfigFileEntry],
    digest: impl Fn(&Path) -> Option<String>,
) -> Vec<EnvironmentFinding> {
    let mut found = Vec::new();
    for file in files {
        let path = Path::new(&file.path);
        let now = digest(path);
        let compared = match (file.state, &file.digest, &now) {
            (ConfigFileState::Absent, _, Some(_)) => Some("appeared"),
            (_, Some(_), None) => Some("disappeared"),
            (_, Some(then), Some(now)) if then != now => Some("changed"),
            _ => None,
        };
        let Some(what) = compared.or(file.changed.then_some("changed")) else {
            continue;
        };
        found.push(EnvironmentFinding::new(
            FindingKind::ConfigurationChanged,
            file.path.clone(),
            format!(
                "it {what} since the serving daemon read it at its start, which goes on with \
                 what it read then"
            ),
            Some("restart the daemon to apply it: `oath daemon restart`".to_owned()),
        ));
    }
    found
}

/// The folders a serving daemon's inspection names, by each project file's
/// folder: the directory holding its `.oath`.
pub(super) fn folders_of(files: &[ConfigFileEntry]) -> Vec<String> {
    files
        .iter()
        .filter(|file| file.layer == ConfigLayer::Project)
        .filter_map(|file| {
            let path = Path::new(&file.path);
            path.ancestors()
                .find(|dir| dir.file_name().is_some_and(|name| name == ".oath"))
                .and_then(Path::parent)
                .map(|folder| folder.display().to_string())
        })
        .collect()
}

/// The machine's part of the text report.
pub(super) fn print_text(machine: &Machine) {
    for finding in &machine.findings {
        println!(
            "{:<11}  {}  {}",
            finding.weight().label(),
            finding.kind.label(),
            finding.subject
        );
        println!("             {}", finding.detail);
        if let Some(fix) = &finding.fix {
            println!("             fix: {fix}");
        }
    }
    if let Some(deployments) = &machine.deployments {
        for reached in &deployments.reached {
            println!("reached      deployment {reached}: its listing names its model");
        }
        for (deployment, why) in &deployments.not_asked {
            println!("not asked    deployment {deployment}: {why}");
        }
    }
    for (name, asked) in &machine.agents {
        match asked {
            Ok(standing) => println!("answered     agent program {name}: {}", stands(standing)),
            Err(why) => println!("did not run  agent program {name}: {why}"),
        }
    }
    for (program, ran) in &machine.ran {
        match ran {
            Ran::Ran(line) => println!("ran          {program} --version: {line}"),
            Ran::Failed(code, line) => println!(
                "did not run  {program} --version: {}{}",
                code.map_or_else(|| "no exit status".to_owned(), |c| format!("exit {c}")),
                if line.is_empty() {
                    String::new()
                } else {
                    format!(", {line}")
                }
            ),
            Ran::Refused(why) => println!("did not run  {program} --version: {why}"),
        }
    }
    println!(
        "machine      {} defect(s), {} for information",
        machine.weighed(Weight::Defect),
        machine.weighed(Weight::Information)
    );
}

/// How an agent program stands, in one line.
fn stands(standing: &Standing) -> String {
    let mut out = vec![standing.version.as_deref().map_or_else(
        || "it gave no version".to_owned(),
        |v| format!("version {v}"),
    )];
    out.extend(standing.signed_in.map(|signed_in| {
        if signed_in {
            "signed in".to_owned()
        } else {
            "not signed in".to_owned()
        }
    }));
    if !standing.models.is_empty() {
        let names: Vec<&str> = standing
            .models
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        out.push(format!("models {}", names.join(", ")));
    }
    out.join("; ")
}

/// The machine's part of the JSON report.
pub(super) fn json(machine: &Machine) -> serde_json::Value {
    let findings: Vec<serde_json::Value> = machine
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "kind": finding.kind.label(),
                "weight": finding.weight().label(),
                "subject": finding.subject,
                "detail": finding.detail,
                "fix": finding.fix,
            })
        })
        .collect();
    let ran: Vec<serde_json::Value> = machine
        .ran
        .iter()
        .map(|(program, ran)| match ran {
            Ran::Ran(line) => serde_json::json!({
                "program": program, "ran": true, "status": 0, "line": line,
            }),
            Ran::Failed(code, line) => serde_json::json!({
                "program": program, "ran": false, "status": code, "line": line,
            }),
            Ran::Refused(why) => serde_json::json!({
                "program": program, "ran": false, "why": why,
            }),
        })
        .collect();
    serde_json::json!({
        "defects": machine.weighed(Weight::Defect),
        "information": machine.weighed(Weight::Information),
        "findings": findings,
        "deployments": machine.deployments.as_ref().map(|d| serde_json::json!({
            "reached": d.reached,
            "not_asked": d.not_asked.iter()
                .map(|(deployment, why)| serde_json::json!({"deployment": deployment, "why": why}))
                .collect::<Vec<_>>(),
        })),
        "ran": ran,
        "agents": machine.agents.iter().map(|(name, asked)| match asked {
            Ok(standing) => serde_json::json!({
                "program": name, "ran": true, "version": standing.version,
                "signed_in": standing.signed_in,
                "models": standing.models.iter().map(|(id, _)| id).collect::<Vec<_>>(),
            }),
            Err(why) => serde_json::json!({"program": name, "ran": false, "why": why}),
        }).collect::<Vec<_>>(),
    })
}

/// How `--redact` rewrites a report for a bug report: each folder's path
/// by a short digest of it, then the person's home by `~`, then every
/// credential `oath_core::secret::redact` finds, in every string.
#[derive(Debug, Default)]
pub(super) struct Redaction {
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
    pub(super) fn new(folders: impl IntoIterator<Item = String>, home: Option<PathBuf>) -> Self {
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
    pub(super) fn text(&self, text: &str) -> String {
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
    pub(super) fn apply(&self, value: &mut serde_json::Value) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, state: ConfigFileState, digest: Option<&str>) -> ConfigFileEntry {
        ConfigFileEntry {
            path: path.to_owned(),
            layer: ConfigLayer::Person,
            kind: oath_protocol::dto::ConfigFileKind::Models,
            state,
            reasons: Vec::new(),
            refuses_start: false,
            digest: digest.map(str::to_owned),
            changed: false,
        }
    }

    // A file the daemon read that changed, appeared or disappeared since its
    // start is `configuration_changed`, information; one the same, or still
    // absent, is not.
    #[test]
    fn a_file_changed_since_the_daemons_start_is_reported_and_one_the_same_is_not() {
        let files = [
            entry("/c/same.toml", ConfigFileState::Found, Some("d1")),
            entry("/c/changed.toml", ConfigFileState::Found, Some("d1")),
            entry("/c/gone.toml", ConfigFileState::SetAside, Some("d1")),
            entry("/c/new.toml", ConfigFileState::Absent, None),
            entry("/c/still-absent.toml", ConfigFileState::Absent, None),
            // The daemon's own account, though its digest is the same now.
            ConfigFileEntry {
                changed: true,
                ..entry("/c/said.toml", ConfigFileState::Found, Some("d1"))
            },
        ];
        let now = |path: &Path| match path.to_str().unwrap() {
            "/c/same.toml" | "/c/said.toml" => Some("d1".to_owned()),
            "/c/changed.toml" => Some("d2".to_owned()),
            "/c/new.toml" => Some("d3".to_owned()),
            _ => None,
        };
        let found = configuration_changed(&files, now);
        let said: Vec<(&str, &str)> = found
            .iter()
            .map(|f| {
                (
                    f.subject.as_str(),
                    f.detail.split(' ').nth(1).unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("/c/changed.toml", "changed"),
                ("/c/gone.toml", "disappeared"),
                ("/c/new.toml", "appeared"),
                ("/c/said.toml", "changed"),
            ]
        );
        assert!(found.iter().all(|f| f.weight() == Weight::Information));
        assert!(
            found[0]
                .fix
                .as_deref()
                .unwrap()
                .contains("oath daemon restart")
        );
    }

    // The file a daemon started from replaced on disk or gone is
    // `executable_replaced`; the same file is not.
    #[test]
    fn a_daemons_executable_replaced_or_gone_is_reported_and_the_same_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("oath");
        std::fs::write(&binary, b"build one").unwrap();
        let record = oath_daemon::HostRecord {
            version: 1,
            role: oath_daemon::HostRole::Daemon,
            pid: 4242,
            process_started: 1,
            executable: binary.clone(),
            executable_identity: oath_daemon::host_lock::ExecutableIdentity::of(
                &std::fs::metadata(&binary).unwrap(),
            ),
            environment: Vec::new(),
            started_at: oath_core::time::Timestamp::from_unix_nanos(0).unwrap(),
            heartbeat_at: oath_core::time::Timestamp::from_unix_nanos(0).unwrap(),
            inherited: None,
        };
        let now = |path: &Path| std::fs::metadata(path).ok();
        assert_eq!(executable_replaced(&record, now(&binary).as_ref()), None);
        // Replaced by rename, as an install does.
        let staged = dir.path().join("oath.new");
        std::fs::write(&staged, b"build two").unwrap();
        std::fs::rename(&staged, &binary).unwrap();
        let found = executable_replaced(&record, now(&binary).as_ref()).unwrap();
        assert_eq!(found.kind, FindingKind::ExecutableReplaced);
        assert_eq!(found.weight(), Weight::Information);
        assert!(found.detail.contains("was replaced"), "{found:?}");
        assert!(found.detail.contains("not the one running"), "{found:?}");
        std::fs::remove_file(&binary).unwrap();
        let found = executable_replaced(&record, now(&binary).as_ref()).unwrap();
        assert!(found.detail.contains("is gone"), "{found:?}");
    }

    // A hard link made or a `chmod` moves only the file's change time, which is
    // no replacement; doctor judges it by the one rule `oath status` and the
    // daemon's notice use, so they never disagree.
    #[test]
    fn a_hard_link_or_a_chmod_is_no_replacement_for_doctor_as_for_status() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("oath");
        std::fs::write(&binary, b"build one").unwrap();
        let started =
            oath_daemon::host_lock::ExecutableIdentity::of(&std::fs::metadata(&binary).unwrap());
        let record = oath_daemon::HostRecord {
            version: 1,
            role: oath_daemon::HostRole::Daemon,
            pid: 4242,
            process_started: 1,
            executable: binary.clone(),
            // Recorded a moment before the link and the `chmod`, so its
            // change time differs from the file's now however coarse the
            // file system's clock is.
            executable_identity: oath_daemon::host_lock::ExecutableIdentity {
                changed_nanos: started.changed_nanos - 1,
                ..started
            },
            environment: Vec::new(),
            started_at: oath_core::time::Timestamp::from_unix_nanos(0).unwrap(),
            heartbeat_at: oath_core::time::Timestamp::from_unix_nanos(0).unwrap(),
            inherited: None,
        };
        std::fs::hard_link(&binary, dir.path().join("another name")).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let now = std::fs::metadata(&binary).unwrap();
        assert_ne!(
            oath_daemon::host_lock::ExecutableIdentity::of(&now),
            record.executable_identity,
            "the change time moved"
        );
        assert!(!record.executable_replaced(), "status: the same file");
        assert_eq!(
            executable_replaced(&record, Some(&now)),
            None,
            "doctor: the same file"
        );
    }

    // `--redact` replaces each folder by a digest of it, the home by `~`, and
    // leaves no credential, in keys as in values.
    #[test]
    fn a_redacted_report_names_no_folder_no_home_and_no_credential() {
        let token = format!("sk-ant-api03-{}", "Q".repeat(40));
        let redaction = Redaction::new(
            // The folder within another named first, as a store may list it.
            [
                "/home/me/work".to_owned(),
                "/home/me/work/secret-project".to_owned(),
                "/srv/elsewhere/".to_owned(),
            ],
            Some(PathBuf::from("/home/me")),
        );
        let mut report = serde_json::json!({
            "database": "/home/me/.local/share/oath/state.db",
            "findings": [{
                "subject": "kernel environment of /home/me/work/secret-project",
                "detail": format!("in /srv/elsewhere/x and /home/me/work: key {token}"),
            }],
            "/home/me/work/secret-project": 1,
        });
        redaction.apply(&mut report);
        let text = report.to_string();
        for leaked in [
            "/home/me",
            "secret-project",
            "/srv/elsewhere",
            "QQQQQQQQQQQQ",
        ] {
            assert!(!text.contains(leaked), "{leaked} in {text}");
        }
        assert_eq!(report["database"], "~/.local/share/oath/state.db");
        let subject = report["findings"][0]["subject"].as_str().unwrap();
        assert!(
            subject.starts_with("kernel environment of <folder "),
            "{subject}"
        );
        // One folder, one digest, and another folder another.
        let detail = report["findings"][0]["detail"].as_str().unwrap();
        assert_eq!(detail.matches("<folder ").count(), 2, "{detail}");
        assert_ne!(
            subject.split("<folder ").nth(1),
            detail.split("<folder ").nth(2)
        );
    }

    #[test]
    fn a_projects_folder_is_the_directory_holding_its_dot_oath() {
        let mut project = entry("/w/repo/.oath/policy.toml", ConfigFileState::Found, None);
        project.layer = ConfigLayer::Project;
        let person = entry(
            "/home/me/.config/oath/models.toml",
            ConfigFileState::Found,
            None,
        );
        assert_eq!(folders_of(&[project, person]), ["/w/repo"]);
    }
}

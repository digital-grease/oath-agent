//! Policy rules read from policy files.
//!
//! # Where rules come from
//!
//! Three directories, one per authority layer. The layer and the scope come
//! from where a file is, never from what it says, so a project file cannot
//! speak as a user or reach beyond its own root:
//!
//! ```text
//! /etc/oath/policies/*.toml          SYSTEM     scope GLOBAL     trusted
//! $XDG_CONFIG_HOME/oath/policies/    USER       scope GLOBAL     trusted
//! <workspace root>/.oath/policies/   WORKSPACE  scope that root  trusted only if the root is
//! ```
//!
//! A project's rules are trusted only when the root's own directory is
//! trusted. Trust is matched by path alone, because identity and revision are
//! read from a repository's own `.git`, which it controls. An untrusted rule contributes its
//! denials and nothing else, in the merge.
//!
//! # Rules are stored, and withdrawn rather than forgotten
//!
//! Decisions cite rules by identity, so a file's rules are stored when it is
//! loaded. A rule already stored with the same layer, scope, provenance, content and trust is
//! the same rule and is not recorded again; a stored rule its file no longer holds, or holds
//! with a different trust, is withdrawn by `policy.rule.revoked`. Only rules from the
//! directories this load read are candidates for withdrawal: another root's project rules are
//! not this load's to judge.
//!
//! # A broken file refuses to start
//!
//! An unknown key warns. Anything else wrong, a file that does not parse, an unknown
//! `schema_version`, an effect, capability or setting that does not exist, or constraints on
//! a rule that cannot mint, is an error, and the host refuses to start: a policy file that
//! half-loaded could drop a `DENY` without anyone noticing. An error names the file and the
//! line, and never quotes its content, which for a project file is a repository's.
//!
//! Files are read once, when a host builds its runtime. Reloading a file a
//! running host has already read waits for.

use std::path::{Path, PathBuf};

use oath_core::capability::{
    Capability, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, PolicySetting, ResourceMatch,
};
use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated, PolicyRuleRevoked, StreamRef};
use oath_core::ids::PolicyRuleId;
use oath_core::time::Clock;
use oath_core::workspace::{Workspace, WorkspaceTrustSubject};
use oath_store::repository::{policy, trust};
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// The largest policy file read.
///
/// **Provisional.** A policy is a few rules; a mebibyte is thousands of them.
/// The bound stops a project from making a host read without end.
pub const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

/// The schema version this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// Which directories a host reads policy files from.
///
/// [`PolicyDirectories::none`] by default, so a runtime built for a test or an
/// embedding reads nothing from the machine it happens to run on. A host that
/// serves a person, the daemon and the CLI, asks for
/// [`PolicyDirectories::host`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyDirectories {
    /// The system/admin directory.
    pub system: Option<PathBuf>,
    /// The user's directory.
    pub user: Option<PathBuf>,
    /// Whether to read the project directory, `.oath/policies` under the root.
    pub project: bool,
}

impl PolicyDirectories {
    /// Read nothing.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The host's directories: `/etc/oath/policies`,
    /// `$XDG_CONFIG_HOME/oath/policies` (default `~/.config/oath/policies`),
    /// and the project's.
    #[must_use]
    pub fn host() -> Self {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|home| PathBuf::from(home).join(".config"))
            });
        Self {
            system: Some(PathBuf::from("/etc/oath/policies")),
            user: config.map(|dir| dir.join("oath").join("policies")),
            project: true,
        }
    }

    /// The project directory under `root`.
    #[must_use]
    pub fn project_dir(root: &Path) -> PathBuf {
        root.join(".oath").join("policies")
    }
}

/// What a load did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyLoadReport {
    /// Rules recorded because they were new, or newly trusted or untrusted.
    pub recorded: Vec<PolicyRuleId>,
    /// Rules found already stored and kept.
    pub kept: usize,
    /// Rules withdrawn because their file no longer holds them.
    pub withdrawn: Vec<PolicyRuleId>,
    /// Unknown keys, each naming its file and line.
    pub warnings: Vec<String>,
}

/// One directory to read, and how its rules speak.
struct Source {
    dir: PathBuf,
    layer: PolicyLayer,
    scope: PolicyScope,
    trusted: bool,
    /// Whether every entry must be a regular file. A project's directory is a
    /// repository's, and a link there could point anywhere on the host.
    regular_only: bool,
}

/// Read the policy files `directories` names for `root`, and bring the stored
/// file rules into line with them.
///
/// # Errors
///
/// Returns [`RuntimeError::Configuration`] for a policy file that is wrong in
/// any way but an unknown key, naming the file and line, and the store's error
/// if a rule cannot be recorded or withdrawn.
pub fn load(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    root: &Workspace,
    directories: &PolicyDirectories,
) -> RuntimeResult<PolicyLoadReport> {
    let mut sources = Vec::new();
    if let Some(dir) = &directories.system {
        sources.push(Source {
            dir: dir.clone(),
            layer: PolicyLayer::System,
            scope: PolicyScope::Global,
            trusted: true,
            regular_only: false,
        });
    }
    if let Some(dir) = &directories.user {
        sources.push(Source {
            dir: dir.clone(),
            layer: PolicyLayer::User,
            scope: PolicyScope::Global,
            trusted: true,
            regular_only: false,
        });
    }
    if directories.project
        && let Some(host_path) = &root.host_path
    {
        // Path trust only: the canonical directory, which the repository cannot
        // claim for itself.
        let subject = WorkspaceTrustSubject::repository_path(host_path.clone())?;
        let trusted = trust::find_in_force(&db.reader()?, &subject)?
            .is_some_and(|record| record.is_in_force(clock.now()));
        sources.push(Source {
            dir: PolicyDirectories::project_dir(Path::new(host_path)),
            layer: PolicyLayer::Workspace,
            scope: PolicyScope::Workspace {
                workspace_id: root.id,
            },
            trusted,
            regular_only: true,
        });
    }

    let mut report = PolicyLoadReport::default();
    let mut loaded = Vec::new();
    for source in &sources {
        for file in policy_files(source)? {
            loaded.extend(parse_file(
                &file,
                source,
                writer,
                clock,
                &mut report.warnings,
            )?);
        }
    }

    let stored = policy::list_file_rules_in_force(&db.reader()?)?;
    let mut used = vec![false; stored.len()];
    for rule in loaded {
        let digest = policy::file_rule_digest(&rule);
        let found = stored.iter().enumerate().position(|(i, s)| {
            !used[i]
                && s.provenance == rule.provenance
                && s.trusted == rule.trusted
                && policy::file_rule_digest(s) == digest
        });
        if let Some(index) = found {
            used[index] = true;
            report.kept += 1;
            continue;
        }
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
        )?;
        report.recorded.push(rule.id);
    }

    let covered: Vec<String> = sources
        .iter()
        .map(|s| format!("{}/", s.dir.display()))
        .collect();
    for (rule, used) in stored.iter().zip(used) {
        let Some(provenance) = &rule.provenance else {
            continue;
        };
        if used || !covered.iter().any(|dir| provenance.starts_with(dir)) {
            continue;
        }
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::PolicyRuleRevoked(PolicyRuleRevoked {
                    rule_id: rule.id,
                    reason: format!("{provenance} no longer holds it, or its trust changed"),
                }),
            )
            .build(),
            vec![StateMutation::RevokePolicyRule { rule_id: rule.id }],
        )?;
        report.withdrawn.push(rule.id);
    }
    for warning in &report.warnings {
        tracing::warn!("{warning}");
    }
    Ok(report)
}

/// The `.toml` files of a source, in name order. A directory that does not
/// exist holds none.
fn policy_files(source: &Source) -> RuntimeResult<Vec<PathBuf>> {
    let fail = |reason: &str| {
        RuntimeError::Configuration(format!(
            "policy directory {}: {reason}",
            source.dir.display()
        ))
    };
    let metadata = match std::fs::symlink_metadata(&source.dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fail(&error.to_string())),
    };
    if source.regular_only && !metadata.is_dir() {
        return Err(fail(
            "a project's policy directory must be a directory, not a link",
        ));
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&source.dir).map_err(|e| fail(&e.to_string()))? {
        let entry = entry.map_err(|e| fail(&e.to_string()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let kind = entry.file_type().map_err(|e| fail(&e.to_string()))?;
        if source.regular_only && !kind.is_file() {
            return Err(fail(
                "a project's policy files must be regular files, not links",
            ));
        }
        files.push(path);
    }
    files.sort();
    Ok(files)
}

/// The rules in one file.
fn parse_file(
    path: &Path,
    source: &Source,
    writer: &EventWriter,
    clock: &dyn Clock,
    warnings: &mut Vec<String>,
) -> RuntimeResult<Vec<PolicyRule>> {
    let shown = path.display().to_string();
    let fail = |line: Option<usize>, reason: &str| {
        RuntimeError::Configuration(match line {
            Some(line) => format!("policy file {shown}, line {line}: {reason}"),
            None => format!("policy file {shown}: {reason}"),
        })
    };
    let size = std::fs::metadata(path)
        .map_err(|e| fail(None, &e.to_string()))?
        .len();
    if size > MAX_POLICY_FILE_BYTES {
        return Err(fail(None, "larger than a policy file may be"));
    }
    let text = std::fs::read_to_string(path).map_err(|e| fail(None, &e.to_string()))?;
    let line_of = |span: Option<std::ops::Range<usize>>| {
        span.map(|span| text[..span.start.min(text.len())].matches('\n').count() + 1)
    };
    // The parser's own message, never its rendering: the rendering quotes the
    // line, and a project's file is a repository's text.
    let table: toml::Table =
        toml::from_str(&text).map_err(|e| fail(line_of(e.span()), e.message()))?;

    let provenance = std::fs::canonicalize(path)
        .map_err(|e| fail(None, &e.to_string()))?
        .to_str()
        .ok_or_else(|| fail(None, "the path is not UTF-8"))?
        .to_owned();

    for key in table.keys() {
        if key != "schema_version" && key != "rule" {
            warnings.push(format!("policy file {shown}: unknown key `{key}` ignored"));
        }
    }
    match table.get("schema_version") {
        Some(toml::Value::Integer(SCHEMA_VERSION)) => {}
        Some(_) => return Err(fail(None, "an unknown schema_version")),
        None => return Err(fail(None, "no schema_version")),
    }
    let Some(rules) = table.get("rule") else {
        return Ok(Vec::new());
    };
    let rules = rules
        .as_array()
        .ok_or_else(|| fail(None, "`rule` must be an array of tables, [[rule]]"))?;

    let mut out = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let number = index + 1;
        let fail = |reason: &str| fail(None, &format!("rule {number}: {reason}"));
        let rule = rule.as_table().ok_or_else(|| fail("not a table"))?;
        for key in rule.keys() {
            if !matches!(
                key.as_str(),
                "effect" | "capability" | "setting" | "priority" | "constraints"
            ) {
                warnings.push(format!(
                    "policy file {shown}: rule {number}: unknown key `{key}` ignored"
                ));
            }
        }
        let effect = match rule.get("effect").and_then(toml::Value::as_str) {
            Some("allow") => PolicyEffect::Allow,
            Some("deny") => PolicyEffect::Deny,
            Some("require_approval") => PolicyEffect::RequireApproval,
            Some(_) => return Err(fail("effect is allow, deny or require_approval")),
            None => return Err(fail("no effect")),
        };
        let matcher = match (rule.get("capability"), rule.get("setting")) {
            (Some(capability), None) => {
                let name = capability
                    .as_str()
                    .ok_or_else(|| fail("capability must be a string"))?;
                let capability: Capability = name
                    .parse()
                    .map_err(|_| fail(&format!("`{name}` is not a capability")))?;
                PolicyMatcher::Capability {
                    capability,
                    resource: ResourceMatch::Any,
                }
            }
            (None, Some(setting)) => {
                let name = setting
                    .as_str()
                    .ok_or_else(|| fail("setting must be a string"))?;
                PolicyMatcher::Setting {
                    setting: PolicySetting::from_name(name)
                        .ok_or_else(|| fail(&format!("`{name}` is not a policy setting")))?,
                }
            }
            (Some(_), Some(_)) => {
                return Err(fail("a rule names a capability or a setting, not both"));
            }
            (None, None) => return Err(fail("a rule names a capability or a setting")),
        };
        let priority = match rule.get("priority") {
            None => 0,
            Some(value) => value
                .as_integer()
                .and_then(|p| i32::try_from(p).ok())
                .ok_or_else(|| fail("priority must be a small integer"))?,
        };
        let constraints = match rule.get("constraints") {
            None => GrantConstraints::default(),
            Some(_) if effect != PolicyEffect::Allow => {
                return Err(fail(
                    "only an allow mints, so only an allow has constraints",
                ));
            }
            Some(value) => {
                let table = value
                    .as_table()
                    .ok_or_else(|| fail("constraints must be a table"))?;
                constraints(table, &fail, warnings, &shown, number)?
            }
        };
        out.push(PolicyRule {
            id: writer.ids().next(),
            scope: source.scope,
            effect,
            matcher,
            constraints,
            source: source.layer,
            priority,
            trusted: source.trusted,
            approved_by: None,
            provenance: Some(provenance.clone()),
            created_at: clock.now(),
            revoked_at: None,
        });
    }
    Ok(out)
}

fn constraints(
    table: &toml::Table,
    fail: &dyn Fn(&str) -> RuntimeError,
    warnings: &mut Vec<String>,
    shown: &str,
    number: usize,
) -> RuntimeResult<GrantConstraints> {
    let count = |key: &str| -> RuntimeResult<Option<u64>> {
        table
            .get(key)
            .map(|value| {
                value
                    .as_integer()
                    .and_then(|v| u64::try_from(v).ok())
                    .ok_or_else(|| fail(&format!("{key} must be a non-negative integer")))
            })
            .transpose()
    };
    for key in table.keys() {
        if !matches!(
            key.as_str(),
            "max_bytes" | "max_operations" | "read_only" | "rate_limit_per_minute"
        ) {
            warnings.push(format!(
                "policy file {shown}: rule {number}: unknown constraint `{key}` ignored"
            ));
        }
    }
    Ok(GrantConstraints {
        max_bytes: count("max_bytes")?,
        max_operations: count("max_operations")?,
        read_only: match table.get("read_only") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| fail("read_only must be true or false"))?,
        },
        rate_limit_per_minute: count("rate_limit_per_minute")?
            .map(|v| u32::try_from(v).map_err(|_| fail("rate_limit_per_minute is too large")))
            .transpose()?,
    })
}

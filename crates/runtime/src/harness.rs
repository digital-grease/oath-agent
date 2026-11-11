//! `harness.toml`: the harness policy a host runs.
//!
//! ```text
//! /etc/oath/harness.toml                SYSTEM
//! $XDG_CONFIG_HOME/oath/harness.toml    USER     where `oath eval promote` writes
//! ```
//!
//! A project's folder has no harness file: a project cannot tune its own
//! ranking, or anything else here. The policy is read when a runtime is
//! built, so a host started after a promotion runs under it.
//!
//! # Layers
//!
//! The built-in policy is version 1. A file gives a version above the
//! policy beneath it and any of the four tables, each whole; the tables it
//! leaves out are the policy beneath's. A file whose version is not above,
//! that cannot be read, or that names a value outside its bounds is set
//! aside with a notice, and the policy beneath stays in effect, so a bad
//! file fails closed to the numbers already trusted.

use oath_core::config_error::{ConfigError, ConfigErrorKind, ConfigFault, ConfigLayer, KeyPath};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use oath_core::harness::{
    ContextPolicy, HarnessPolicy, PolicyTable, RankingPolicy, RecallPolicy, ToolPolicy,
};

/// The file's name.
pub const HARNESS_FILE: &str = "harness.toml";

/// The file format this build reads.
pub const HARNESS_FILE_VERSION: u32 = 1;

/// The largest harness file read. **Provisional**: the whole policy is a
/// few dozen lines.
pub const MAX_HARNESS_FILE_BYTES: u64 = 64 * 1024;

/// Where the harness files are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarnessDirectories {
    /// The system's file, `/etc/oath/harness.toml`.
    pub system: Option<PathBuf>,
    /// The person's, `$XDG_CONFIG_HOME/oath/harness.toml`.
    pub user: Option<PathBuf>,
}

impl HarnessDirectories {
    /// Read nothing: the built-in policy alone.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The host's files.
    #[must_use]
    pub fn host() -> Self {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        Self {
            system: Some(PathBuf::from("/etc/oath").join(HARNESS_FILE)),
            user: config.map(|dir| dir.join("oath").join(HARNESS_FILE)),
        }
    }
}

/// Where the policy in effect came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessLayer {
    /// Compiled in.
    Builtin,
    /// The system's file.
    System,
    /// The person's file.
    User,
}

/// One harness file, as read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HarnessFile {
    /// Its version, which a file in a layer must give.
    pub version: Option<u32>,
    /// `[ranking]`, if given.
    pub ranking: Option<RankingPolicy>,
    /// `[recall]`, if given.
    pub recall: Option<RecallPolicy>,
    /// `[context]`, if given.
    pub context: Option<ContextPolicy>,
    /// `[tools]`, if given.
    pub tools: Option<ToolPolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema_version: u32,
    version: Option<u32>,
    ranking: Option<RankingPolicy>,
    recall: Option<RecallPolicy>,
    context: Option<ContextPolicy>,
    tools: Option<ToolPolicy>,
}

impl HarnessFile {
    /// The tables it gives, in order.
    #[must_use]
    pub fn tables(&self) -> Vec<PolicyTable> {
        PolicyTable::ALL
            .into_iter()
            .filter(|t| match t {
                PolicyTable::MemoryRanking => self.ranking.is_some(),
                PolicyTable::RecallRequests => self.recall.is_some(),
                PolicyTable::ContextBudget => self.context.is_some(),
                PolicyTable::ToolPresentation => self.tools.is_some(),
            })
            .collect()
    }

    /// The policy it makes over `beneath`: its tables, and the rest
    /// `beneath`'s, at its version or else `beneath`'s.
    #[must_use]
    pub fn over(&self, beneath: &HarnessPolicy) -> HarnessPolicy {
        HarnessPolicy {
            version: self.version.unwrap_or(beneath.version),
            ranking: self.ranking.unwrap_or(beneath.ranking),
            recall: self.recall.unwrap_or(beneath.recall),
            context: self.context.unwrap_or(beneath.context),
            tools: self.tools.unwrap_or(beneath.tools),
        }
    }

    /// The same file with `table` given as `policy` has it.
    #[must_use]
    pub const fn giving(mut self, policy: &HarnessPolicy, table: PolicyTable) -> Self {
        match table {
            PolicyTable::MemoryRanking => self.ranking = Some(policy.ranking),
            PolicyTable::RecallRequests => self.recall = Some(policy.recall),
            PolicyTable::ContextBudget => self.context = Some(policy.context),
            PolicyTable::ToolPresentation => self.tools = Some(policy.tools),
        }
        self
    }
}

/// Read a harness file's text. Every value is checked against its bounds
/// when the file is laid over the policy beneath it, since a ranking table
/// is judged whole.
///
/// # Errors
///
/// Says what is wrong with it.
pub fn parse(text: &str) -> Result<HarnessFile, String> {
    parse_faulted(text).map_err(|fault| fault.to_string())
}

/// Read a harness file's text, what refuses it said as a
/// [`ConfigFault`]: its kind, its key's path and the parser's span, never
/// a value.
///
/// # Errors
///
/// The fault that sets the file aside.
pub fn parse_faulted(text: &str) -> Result<HarnessFile, ConfigFault> {
    let raw: Raw = toml::from_str(text).map_err(|e| ConfigFault::from_toml(text, &e))?;
    if raw.schema_version != HARNESS_FILE_VERSION {
        return Err(ConfigFault::new(
            ConfigErrorKind::Version,
            KeyPath::of(&["schema_version"]),
            format!("is not {HARNESS_FILE_VERSION}, the version this build reads"),
        ));
    }
    if raw.version == Some(0) {
        return Err(ConfigFault::invalid(
            KeyPath::of(&["version"]),
            "a version is from 1",
        ));
    }
    Ok(HarnessFile {
        version: raw.version,
        ranking: raw.ranking,
        recall: raw.recall,
        context: raw.context,
        tools: raw.tools,
    })
}

/// Read the harness file at `path`.
///
/// # Errors
///
/// Says why it cannot be read or is not a harness file.
pub fn read_file(path: &Path) -> Result<HarnessFile, String> {
    read_file_in(path, None).map_err(|error| error.to_string())
}

/// Read the harness file at `path`, of `layer`, what refuses it placed in
/// the file.
///
/// # Errors
///
/// The [`ConfigError`] that sets it aside.
pub fn read_file_in(path: &Path, layer: Option<ConfigLayer>) -> Result<HarnessFile, ConfigError> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_HARNESS_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| {
            ConfigError::of_file(
                path,
                layer,
                ConfigErrorKind::Syntax,
                format!("cannot be read: {e}"),
            )
        })?;
    if bytes.len() as u64 > MAX_HARNESS_FILE_BYTES {
        return Err(ConfigError::of_file(
            path,
            layer,
            ConfigErrorKind::TooLarge,
            format!("larger than {MAX_HARNESS_FILE_BYTES} bytes"),
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| ConfigError::of_file(path, layer, ConfigErrorKind::Syntax, "not UTF-8"))?;
    parse_faulted(&text).map_err(|fault| ConfigError::in_file(path, layer, &text, fault))
}

/// The policy in effect, and how it came to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InEffect {
    /// The policy.
    pub policy: HarnessPolicy,
    /// The layer that last gave it.
    pub layer: HarnessLayer,
    /// That layer's file.
    pub file: Option<PathBuf>,
    /// The policy beneath the person's layer: the system's, or the
    /// built-in one.
    pub beneath_user: HarnessPolicy,
    /// The person's own file, as read, when it is in effect.
    pub user_file: Option<HarnessFile>,
    /// Each file set aside, and why.
    pub notices: Vec<String>,
}

/// The policy `directories` give. A file set aside is in
/// [`InEffect::notices`], for the caller to report.
#[must_use]
pub fn load(directories: &HarnessDirectories) -> InEffect {
    let mut out = InEffect {
        policy: HarnessPolicy::BUILTIN,
        layer: HarnessLayer::Builtin,
        file: None,
        beneath_user: HarnessPolicy::BUILTIN,
        user_file: None,
        notices: Vec::new(),
    };
    for (layer, path) in [
        (HarnessLayer::System, &directories.system),
        (HarnessLayer::User, &directories.user),
    ] {
        if layer == HarnessLayer::User {
            out.beneath_user = out.policy;
        }
        let Some(path) = path else { continue };
        if !path.exists() {
            continue;
        }
        let config_layer = if layer == HarnessLayer::System {
            ConfigLayer::System
        } else {
            ConfigLayer::Person
        };
        let laid = read_file_in(path, Some(config_layer))
            .map_err(|error| error.to_string())
            .and_then(|file| {
                lay(&file, &out.policy)
                    .map(|p| (file, p))
                    .map_err(|why| format!("{}: {why}", path.display()))
            });
        match laid {
            Ok((file, policy)) => {
                out.policy = policy;
                out.layer = layer;
                out.file = Some(path.clone());
                if layer == HarnessLayer::User {
                    out.user_file = Some(file);
                }
            }
            Err(why) => out.notices.push(why),
        }
    }
    out
}

/// `file` laid over `beneath`, as a layer's file is.
///
/// # Errors
///
/// Says why it may not be: no version, a version not above `beneath`'s,
/// or a value outside its bounds.
pub fn lay(file: &HarnessFile, beneath: &HarnessPolicy) -> Result<HarnessPolicy, String> {
    let Some(version) = file.version else {
        return Err("names no version".to_owned());
    };
    if version <= beneath.version {
        return Err(format!(
            "version {version} is not above {}, the policy beneath it",
            beneath.version
        ));
    }
    let policy = file.over(beneath);
    policy.validate().map_err(|problems| problems.join("; "))?;
    Ok(policy)
}

/// The text `file` is written as, which reads back as it.
#[must_use]
pub fn render(file: &HarnessFile) -> String {
    let mut out = format!("schema_version = {HARNESS_FILE_VERSION}\n");
    if let Some(version) = file.version {
        out.push_str(&format!("version = {version}\n"));
    }
    let policy = file.over(&HarnessPolicy::BUILTIN);
    let fields = policy.fields();
    for table in file.tables() {
        let mine: Vec<_> = fields.iter().filter(|f| f.table == table).collect();
        let mut sections: Vec<String> = Vec::new();
        for field in &mine {
            let section = field
                .name
                .split_once('.')
                .map_or(String::new(), |(s, _)| s.to_owned());
            if !sections.contains(&section) {
                sections.push(section);
            }
        }
        // A table's own fields come before its sub-tables, as TOML needs.
        sections.sort_by_key(|s| !s.is_empty());
        for section in sections {
            if section.is_empty() {
                out.push_str(&format!("\n[{}]\n", table.key()));
            } else {
                out.push_str(&format!("\n[{}.{section}]\n", table.key()));
            }
            for field in &mine {
                let (in_section, name) = field
                    .name
                    .split_once('.')
                    .map_or(("", field.name.as_str()), |(s, n)| (s, n));
                if in_section != section {
                    continue;
                }
                let value = match &field.value {
                    oath_core::harness::FieldValue::Choice(c) => format!("\"{c}\""),
                    _ => field.value_text(),
                };
                out.push_str(&format!("{name} = {value}\n"));
            }
        }
    }
    out
}

/// The policy's digest, its identity in reports and promotions.
#[must_use]
pub fn digest(policy: &HarnessPolicy) -> String {
    let bytes = serde_json::to_vec(policy).unwrap_or_default();
    oath_store::artifact::content_digest(&bytes).to_string()
}

/// Write the person's harness file as `file`, atomically, and return its
/// path.
///
/// # Errors
///
/// Says why it could not be written.
pub fn write_user_file(
    directories: &HarnessDirectories,
    file: &HarnessFile,
) -> Result<PathBuf, String> {
    let path = directories
        .user
        .clone()
        .ok_or_else(|| "no configuration directory: set HOME".to_owned())?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, render(file)).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::harness::{Fraction, ProactiveRecall};

    fn dirs(root: &Path) -> HarnessDirectories {
        HarnessDirectories {
            system: Some(root.join("system").join(HARNESS_FILE)),
            user: Some(root.join("user").join(HARNESS_FILE)),
        }
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn a_host_with_no_file_runs_the_builtin_policy() {
        let root = tempfile::tempdir().unwrap();
        let in_effect = load(&dirs(root.path()));
        assert_eq!(in_effect.policy, HarnessPolicy::BUILTIN);
        assert_eq!(in_effect.layer, HarnessLayer::Builtin);
        assert!(in_effect.notices.is_empty());
    }

    #[test]
    fn every_rendered_policy_reads_back_as_itself() {
        let mut policy = HarnessPolicy::BUILTIN;
        policy.version = 3;
        policy.recall.proactive = ProactiveRecall::OncePerTurn;
        policy.ranking.weights.exact = Fraction::from_millionths(240_000).unwrap();
        policy.ranking.weights.lexical = Fraction::from_millionths(210_000).unwrap();
        let mut file = HarnessFile {
            version: Some(3),
            ..HarnessFile::default()
        };
        for table in PolicyTable::ALL {
            file = file.giving(&policy, table);
        }
        let text = render(&file);
        let back = parse(&text).unwrap();
        assert_eq!(back, file, "{text}");
        assert_eq!(back.over(&HarnessPolicy::BUILTIN), policy);
    }

    // A file at a layer is above the policy beneath it, and a value outside its
    // bounds is refused, so a bad file fails closed to the policy beneath.
    #[test]
    fn a_file_not_above_the_policy_beneath_or_out_of_bounds_is_set_aside() {
        let root = tempfile::tempdir().unwrap();
        let d = dirs(root.path());
        write(
            d.system.as_ref().unwrap(),
            "schema_version = 1\nversion = 2\n[tools]\nmax_selected_tools = 8\n\
             search_results = 4\nselected_order = \"FIRST_SELECTED_FIRST\"\n",
        );
        write(
            d.user.as_ref().unwrap(),
            "schema_version = 1\nversion = 2\n[context]\noptional_cap_tokens = 12000\n\
             optional_share = 0.5\ntranscript_tail_messages = 20\n",
        );
        let in_effect = load(&d);
        assert_eq!(in_effect.layer, HarnessLayer::System);
        assert_eq!(in_effect.policy.tools.max_selected_tools, 8);
        assert_eq!(in_effect.policy.context, HarnessPolicy::BUILTIN.context);
        assert!(
            in_effect.notices[0].contains("version 2 is not above 2"),
            "{:?}",
            in_effect.notices
        );

        write(
            d.user.as_ref().unwrap(),
            "schema_version = 1\nversion = 3\n[context]\noptional_cap_tokens = 12000\n\
             optional_share = 0.95\ntranscript_tail_messages = 20\n",
        );
        let in_effect = load(&d);
        assert_eq!(in_effect.layer, HarnessLayer::System);
        assert!(
            in_effect.notices[0].contains("context.optional_share"),
            "{:?}",
            in_effect.notices
        );

        write(
            d.user.as_ref().unwrap(),
            "schema_version = 1\nversion = 3\n[context]\noptional_cap_tokens = 12000\n\
             optional_share = 0.5\ntranscript_tail_messages = 20\n",
        );
        let in_effect = load(&d);
        assert_eq!(in_effect.layer, HarnessLayer::User);
        assert_eq!(in_effect.policy.version, 3);
        assert_eq!(in_effect.policy.context.optional_cap_tokens, 12_000);
        // The system's tools table still holds beneath the person's file.
        assert_eq!(in_effect.policy.tools.max_selected_tools, 8);
        assert_eq!(in_effect.beneath_user.version, 2);
    }

    #[test]
    fn an_unknown_key_or_a_partial_table_is_refused() {
        assert!(parse("schema_version = 1\nversion = 2\nranking_weight = 1\n").is_err());
        assert!(
            parse("schema_version = 1\nversion = 2\n[tools]\nmax_selected_tools = 8\n").is_err()
        );
        assert!(parse("schema_version = 2\n").is_err());
    }
}

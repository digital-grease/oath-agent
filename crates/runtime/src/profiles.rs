//! Agent profiles a host loads from configuration.
//!
//! ```text
//! compiled in                          BUILTIN    root@1, explorer@4, implementer@5, verifier@6
//! /etc/oath/profiles/<name>.toml       SYSTEM
//! $XDG_CONFIG_HOME/oath/profiles/      USER       where `oath profile adopt` writes
//! <root>/.oath/profiles/               PROJECT    only for a trusted root, only a variant
//! ```
//!
//! # A lower layer never broadens a higher one
//!
//! A profile a lower layer declares under a name a higher one already
//! declares replaces it, at a higher version, and its capability ceiling is
//! the intersection of its own and every higher layer's for that name. A project may vary a
//! profile declared above it and may not declare a new one, and a project's files are read only
//! for a root the person trusts, as its policy files are. A ceiling is not a grant either way: a
//! child's authority is still derived from its parent's.
//!
//! # Versions are immutable
//!
//! A version, once recorded in a store, is that content for good: a file
//! giving a recorded name and version other content is refused when it would
//! be used, as a case is. Nothing here writes a profile file but a person's `oath profile
//! adopt`, and nothing writes one automatically.
//!
//! # What a file says
//!
//! Its name and version, its role in prose, its epistemic role, its
//! capability ceiling, its inference requirements, never a model's name, and its instructions:
//! bounded text, compiled as the profile's own fragment below the task record and never
//! authority. Unknown keys are refused, as `skill.toml`'s are, since a typo must never quietly
//! widen or drop anything.

use oath_core::config_error::{ConfigError, ConfigErrorKind, ConfigFault, ConfigLayer, KeyPath};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use oath_core::agent::{
    AgentProfile, CapabilityCeiling, EpistemicRole, MAX_PROFILE_INSTRUCTION_BYTES,
    ProfileDefinition, ProfileStatus,
};
use oath_core::capability::{Capability, DelegationPolicy};
use oath_core::inference::{InferenceRequirements, Modality, ReasoningIntensity};

use crate::error::{RuntimeError, RuntimeResult};

/// The directory profiles are read from in each configuration directory.
pub const PROFILES_DIR: &str = "profiles";

/// The profile file format this build reads.
pub const PROFILE_FILE_VERSION: u32 = 1;

/// The largest profile file read. **Provisional**: its instructions are at
/// most eight kibibytes, and the rest is a few lines.
pub const MAX_PROFILE_FILE_BYTES: u64 = 64 * 1024;

/// The root agent's profile's name.
pub const ROOT: &str = "root";

/// The eval agent's profile's name: the root of a mining lab's one session,
/// drafting cases from what mining found.
pub const EVALUATOR: &str = "evaluator";

/// The proposer's profile's name: the root of a proposing lab's one
/// session, proposing one narrow harness change.
pub const PROPOSER: &str = "proposer";

/// The profiles a session's root is made from, and never a child: the
/// person's root and the host's own agents.
pub const ROOT_PROFILES: [&str; 3] = [ROOT, EVALUATOR, PROPOSER];

/// Whether `name` is a root's profile, which no agent delegates to.
#[must_use]
pub fn is_root_profile(name: &str) -> bool {
    ROOT_PROFILES.contains(&name)
}

/// Where profile files are read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileDirectories {
    /// The system's, `/etc/oath/profiles`.
    pub system: Option<PathBuf>,
    /// The person's, `$XDG_CONFIG_HOME/oath/profiles`.
    pub user: Option<PathBuf>,
    /// Whether a trusted root's `.oath/profiles` is read.
    pub project: bool,
}

impl ProfileDirectories {
    /// Read nothing: the built-in profiles alone.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The host's directories.
    #[must_use]
    pub fn host() -> Self {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        Self {
            system: Some(PathBuf::from("/etc/oath").join(PROFILES_DIR)),
            user: config.map(|dir| dir.join("oath").join(PROFILES_DIR)),
            project: true,
        }
    }

    /// A root's own profiles directory.
    #[must_use]
    pub fn project_dir(root: &Path) -> PathBuf {
        root.join(".oath").join(PROFILES_DIR)
    }
}

/// Which layer a profile's effective definition came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProfileLayer {
    /// Compiled into this build.
    Builtin,
    /// The system's configuration.
    System,
    /// The person's configuration.
    User,
    /// A trusted project's.
    Project,
    /// An evaluation variant's, for one lab's runs.
    Variant,
}

/// A profile as loaded: its effective definition, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedProfile {
    /// The definition, its ceiling already intersected with every higher
    /// layer's.
    pub definition: ProfileDefinition,
    /// Its layer.
    pub layer: ProfileLayer,
    /// Its file, when it has one.
    pub file: Option<PathBuf>,
}

/// The profiles in effect: one per name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profiles {
    by_name: BTreeMap<String, LoadedProfile>,
    /// For each name, the definitions of every layer above the effective
    /// one, highest first, whose ceilings bound a lower layer's.
    above: BTreeMap<String, Vec<ProfileDefinition>>,
    notices: Vec<String>,
}

impl Default for Profiles {
    fn default() -> Self {
        Self::builtins()
    }
}

impl Profiles {
    /// The built-in profiles alone.
    #[must_use]
    pub fn builtins() -> Self {
        Self {
            by_name: builtin_definitions()
                .into_iter()
                .map(|definition| {
                    (
                        definition.name.clone(),
                        LoadedProfile {
                            definition,
                            layer: ProfileLayer::Builtin,
                            file: None,
                        },
                    )
                })
                .collect(),
            above: BTreeMap::new(),
            notices: Vec::new(),
        }
    }

    /// The built-ins with `directories`' files over them, and a project's
    /// from `project` when it is given, which a caller gives only for a root
    /// the person trusts.
    ///
    /// Never fails: a file that cannot be read or is refused is a notice,
    /// and the layer above it stays in effect.
    #[must_use]
    pub fn load(directories: &ProfileDirectories, project: Option<&Path>) -> Self {
        Self::own(directories).with_project(directories, project)
    }

    /// The built-in ones, the system's and the person's own: what a host holds,
    /// read as it starts and again when its person says to.
    #[must_use]
    pub fn own(directories: &ProfileDirectories) -> Self {
        let mut profiles = Self::builtins();
        for (dir, layer) in [
            (&directories.system, ProfileLayer::System),
            (&directories.user, ProfileLayer::User),
        ] {
            if let Some(dir) = dir {
                profiles.read_layer(dir, layer);
            }
        }
        profiles
    }

    /// These, with the one named `name` as `now` has it, and every other as it is held.
    #[must_use]
    pub fn with_one(mut self, now: &Self, name: &str) -> Self {
        match now.by_name.get(name) {
            Some(profile) => self.by_name.insert(name.to_owned(), profile.clone()),
            None => self.by_name.remove(name),
        };
        match now.above.get(name) {
            Some(above) => self.above.insert(name.to_owned(), above.clone()),
            None => self.above.remove(name),
        };
        self
    }

    /// The same, with the project's in `project` over them.
    #[must_use]
    pub fn with_project(
        mut self,
        directories: &ProfileDirectories,
        project: Option<&Path>,
    ) -> Self {
        if let Some(root) = project.filter(|_| directories.project) {
            self.read_layer(
                &ProfileDirectories::project_dir(root),
                ProfileLayer::Project,
            );
        }
        self
    }

    fn read_layer(&mut self, dir: &Path, layer: ProfileLayer) {
        // A project's directory, and the `.oath` that holds it, are refused
        // when either is a link, never followed: a repository's link would
        // otherwise make a directory outside it the project's profiles, as
        // a linked policy directory would.
        if layer == ProfileLayer::Project {
            for part in [dir.parent(), Some(dir)].into_iter().flatten() {
                match std::fs::symlink_metadata(part) {
                    Ok(meta) if !meta.is_dir() => {
                        self.notices.push(format!(
                            "{}: a link or a file where a directory belongs is refused, never \
                             followed",
                            part.display()
                        ));
                        return;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                    Err(e) => {
                        self.notices
                            .push(format!("{}: cannot be read: {e}", part.display()));
                        return;
                    }
                }
            }
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                self.notices
                    .push(format!("{}: cannot be read: {e}", dir.display()));
                return;
            }
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        files.sort();
        for file in files {
            let config_layer = match layer {
                ProfileLayer::System => ConfigLayer::System,
                ProfileLayer::Project => ConfigLayer::Project,
                _ => ConfigLayer::Person,
            };
            let read = read_file_in(&file, layer == ProfileLayer::Project, Some(config_layer))
                .map_err(|error| error.to_string())
                .and_then(|definition| {
                    self.adopt(definition, layer, Some(file.clone()))
                        .map_err(|why| format!("{}: {why}", file.display()))
                });
            if let Err(why) = read {
                self.notices.push(why);
            }
        }
    }

    /// Put `definition` in effect at `layer`, over whatever is above it.
    fn adopt(
        &mut self,
        mut definition: ProfileDefinition,
        layer: ProfileLayer,
        file: Option<PathBuf>,
    ) -> Result<(), String> {
        validate(&definition)?;
        let current = self.by_name.get(&definition.name);
        if let Some(current) = current {
            if definition.version <= current.definition.version {
                return Err(format!(
                    "declares {}@{}, and {}@{} is already in effect from a higher layer: \
                     a lower layer gives a profile a higher version",
                    definition.name,
                    definition.version,
                    current.definition.name,
                    current.definition.version
                ));
            }
        } else if layer == ProfileLayer::Project {
            return Err(format!(
                "a project may vary a profile declared above it, and no layer above \
                 declares `{}`",
                definition.name
            ));
        }
        // The ceiling: its own, within every higher layer's for the name.
        let mut bounds = self
            .above
            .get(&definition.name)
            .cloned()
            .unwrap_or_default();
        if let Some(current) = current {
            bounds.push(current.definition.clone());
        }
        let ceilings: Vec<BTreeSet<Capability>> = bounds
            .iter()
            .filter(|d| !is_root_profile(&d.name))
            .map(|d| d.capability_ceiling.iter().cloned().collect())
            .collect();
        if !ceilings.is_empty() {
            definition
                .capability_ceiling
                .retain(|c| ceilings.iter().all(|ceiling| ceiling.contains(c)));
        }
        self.above.insert(definition.name.clone(), bounds);
        self.by_name.insert(
            definition.name.clone(),
            LoadedProfile {
                definition,
                layer,
                file,
            },
        );
        Ok(())
    }

    /// The same profiles, with `overrides` in effect for one evaluation
    /// variant's runs: each a version higher than the one it replaces, its
    /// ceiling within the system's and the built-in's for its name, as a
    /// person's own file's would be.
    ///
    /// # Errors
    ///
    /// Returns why an override cannot be put in effect.
    pub fn with_overrides(mut self, overrides: &[ProfileDefinition]) -> Result<Self, String> {
        for definition in overrides {
            self.adopt(definition.clone(), ProfileLayer::Variant, None)
                .map_err(|why| format!("{}@{}: {why}", definition.name, definition.version))?;
        }
        Ok(self)
    }

    /// The profile in effect under `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&LoadedProfile> {
        self.by_name.get(name)
    }

    /// Every profile in effect, by name.
    pub fn iter(&self) -> impl Iterator<Item = &LoadedProfile> {
        self.by_name.values()
    }

    /// What loading refused or could not read.
    #[must_use]
    pub fn notices(&self) -> &[String] {
        &self.notices
    }
}

/// The epistemic roles a child may be made with: the four a workspace. A
/// synthesizer is the parent itself and an orchestrator the root.
pub const DELEGABLE_ROLES: [EpistemicRole; 4] = [
    EpistemicRole::Explorer,
    EpistemicRole::Implementer,
    EpistemicRole::Reviewer,
    EpistemicRole::Verifier,
];

/// Whether `definition` is one a host may put in effect.
///
/// # Errors
///
/// Returns why not.
pub fn validate(definition: &ProfileDefinition) -> Result<(), String> {
    if !oath_core::inference::valid_catalog_name(&definition.name) {
        return Err(format!(
            "`{}` is not a profile name: lowercase letters, digits, `-`, `.` or `_`, \
             at most 64",
            definition.name
        ));
    }
    if definition.version == 0 {
        return Err("a profile's versions count from 1".to_owned());
    }
    if definition.role.trim().is_empty() || definition.role.len() > 1024 {
        return Err("a profile's role is a sentence, at most a kibibyte".to_owned());
    }
    if definition.instructions.len() > MAX_PROFILE_INSTRUCTION_BYTES {
        return Err(format!(
            "its instructions are {} bytes, over {MAX_PROFILE_INSTRUCTION_BYTES}",
            definition.instructions.len()
        ));
    }
    if is_root_profile(&definition.name) {
        if definition.name == ROOT && definition.epistemic_role != EpistemicRole::Implementer {
            return Err("the root works its task, as an IMPLEMENTER".to_owned());
        }
        if definition.name != ROOT && definition.epistemic_role != EpistemicRole::Explorer {
            return Err("the host's own agents read and propose, as EXPLORERs".to_owned());
        }
        if !definition.capability_ceiling.is_empty() {
            return Err(
                "the root's authority is the grant its host gives; a root profile names no \
                 ceiling"
                    .to_owned(),
            );
        }
    } else if !DELEGABLE_ROLES.contains(&definition.epistemic_role) {
        return Err(format!(
            "a child is an EXPLORER, an IMPLEMENTER, a REVIEWER or a VERIFIER, not {:?}",
            definition.epistemic_role
        ));
    }
    Ok(())
}

/// A profile file, as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema_version: u32,
    name: String,
    version: u32,
    role: String,
    epistemic_role: EpistemicRole,
    #[serde(default)]
    capability_ceiling: Vec<String>,
    #[serde(default)]
    inference: Inference,
    #[serde(default)]
    instructions: String,
}

/// A profile's inference requirements, as written: capabilities, never a
/// model.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inference {
    min_context_tokens: Option<u64>,
    min_output_tokens: Option<u64>,
    #[serde(default)]
    modalities: Vec<Modality>,
    #[serde(default)]
    requires_tools: bool,
    #[serde(default)]
    requires_structured_output: bool,
    reasoning: Option<ReasoningIntensity>,
    #[serde(default)]
    prefer_different_model_family: bool,
}

/// `definition` as its file would read back: what [`parse`] normalizes,
/// normalized.
#[must_use]
pub fn normalized(mut definition: ProfileDefinition) -> ProfileDefinition {
    definition.instructions = definition.instructions.trim().to_owned();
    definition
}

/// The definition a profile file's text declares, `expected` its file's
/// stem when it has one.
///
/// # Errors
///
/// Returns why the text is not a profile.
pub fn parse(text: &str, expected: Option<&str>) -> Result<ProfileDefinition, String> {
    parse_faulted(text, expected).map_err(|fault| fault.to_string())
}

/// The definition a profile file's text declares, as [`parse`] reads it,
/// what refuses it said as a [`ConfigFault`]: its kind, its key's path
/// and the parser's span, never a value, which for a project's profile is
/// a repository's text.
///
/// # Errors
///
/// The fault that refuses the file.
pub fn parse_faulted(text: &str, expected: Option<&str>) -> Result<ProfileDefinition, ConfigFault> {
    let file: File = toml::from_str(text).map_err(|e| ConfigFault::from_toml(text, &e))?;
    if file.schema_version != PROFILE_FILE_VERSION {
        return Err(ConfigFault::new(
            ConfigErrorKind::Version,
            KeyPath::of(&["schema_version"]),
            format!("is not {PROFILE_FILE_VERSION}, the version this build reads"),
        ));
    }
    if let Some(stem) = expected
        && stem != file.name
    {
        return Err(ConfigFault::new(
            ConfigErrorKind::Conflict,
            KeyPath::of(&["name"]),
            "is not the name the file is named for",
        ));
    }
    let capability_ceiling = file
        .capability_ceiling
        .iter()
        .enumerate()
        .map(|(index, name)| {
            name.parse::<Capability>().map_err(|_| {
                ConfigFault::invalid(
                    KeyPath::of(&["capability_ceiling"]).index(index),
                    "is not a capability",
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let definition = ProfileDefinition {
        name: file.name,
        version: file.version,
        role: file.role,
        epistemic_role: file.epistemic_role,
        capability_ceiling,
        inference_requirements: InferenceRequirements {
            min_context_tokens: file.inference.min_context_tokens,
            min_output_tokens: file.inference.min_output_tokens,
            required_modalities: file.inference.modalities,
            requires_tools: file.inference.requires_tools,
            requires_structured_output: file.inference.requires_structured_output,
            desired_reasoning: file.inference.reasoning,
            prefer_different_model_family: file.inference.prefer_different_model_family,
        },
        instructions: file.instructions,
    };
    let definition = normalized(definition);
    validate(&definition).map_err(|why| ConfigFault::invalid(KeyPath::top(), why))?;
    Ok(definition)
}

/// The definition a profile file at `path` declares. A link in a project's
/// directory is refused rather than followed: a repository's file could
/// otherwise make one outside it a profile.
///
/// # Errors
///
/// Returns why it cannot be read or is not a profile.
pub fn read_file(path: &Path, regular_only: bool) -> Result<ProfileDefinition, String> {
    read_file_in(path, regular_only, None).map_err(|error| error.to_string())
}

/// The definition the profile file at `path`, of `layer`, declares, as
/// [`read_file`] reads it, what refuses it placed in the file.
///
/// # Errors
///
/// The [`ConfigError`] that refuses it.
pub fn read_file_in(
    path: &Path,
    regular_only: bool,
    layer: Option<ConfigLayer>,
) -> Result<ProfileDefinition, ConfigError> {
    use std::io::Read as _;
    let unreadable = |why: String| ConfigError::of_file(path, layer, ConfigErrorKind::Syntax, why);
    let metadata =
        std::fs::symlink_metadata(path).map_err(|e| unreadable(format!("cannot be read: {e}")))?;
    if regular_only && !metadata.is_file() {
        return Err(unreadable(
            "a link or a directory in a project is refused, never followed".to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_PROFILE_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| unreadable(format!("cannot be read: {e}")))?;
    if bytes.len() as u64 > MAX_PROFILE_FILE_BYTES {
        return Err(ConfigError::of_file(
            path,
            layer,
            ConfigErrorKind::TooLarge,
            format!("larger than {MAX_PROFILE_FILE_BYTES} bytes"),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| unreadable("not UTF-8".to_owned()))?;
    parse_faulted(&text, path.file_stem().and_then(|s| s.to_str()))
        .map_err(|fault| ConfigError::in_file(path, layer, &text, fault))
}

/// The text a file declaring `definition` is written as, which reads back
/// as it.
#[must_use]
pub fn render(definition: &ProfileDefinition) -> String {
    let mut out = format!(
        "schema_version = {PROFILE_FILE_VERSION}\nname = {}\nversion = {}\nrole = {}\n\
         epistemic_role = {}\n",
        toml_string(&definition.name),
        definition.version,
        toml_string(&definition.role),
        toml_string(
            &serde_json::to_value(definition.epistemic_role)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        ),
    );
    if !definition.capability_ceiling.is_empty() {
        let names: Vec<String> = definition
            .capability_ceiling
            .iter()
            .map(|c| toml_string(&c.to_string()))
            .collect();
        out.push_str(&format!("capability_ceiling = [{}]\n", names.join(", ")));
    }
    if !definition.instructions.is_empty() {
        out.push_str(&format!(
            "instructions = {}\n",
            toml_string(&definition.instructions)
        ));
    }
    let r = &definition.inference_requirements;
    let mut inference = String::new();
    if let Some(n) = r.min_context_tokens {
        inference.push_str(&format!("min_context_tokens = {n}\n"));
    }
    if let Some(n) = r.min_output_tokens {
        inference.push_str(&format!("min_output_tokens = {n}\n"));
    }
    if !r.required_modalities.is_empty() {
        let names: Vec<String> = r
            .required_modalities
            .iter()
            .filter_map(|m| serde_json::to_value(m).ok())
            .filter_map(|v| v.as_str().map(toml_string))
            .collect();
        inference.push_str(&format!("modalities = [{}]\n", names.join(", ")));
    }
    if r.requires_tools {
        inference.push_str("requires_tools = true\n");
    }
    if r.requires_structured_output {
        inference.push_str("requires_structured_output = true\n");
    }
    if let Some(reasoning) = r.desired_reasoning
        && let Some(name) = serde_json::to_value(reasoning)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
    {
        inference.push_str(&format!("reasoning = {}\n", toml_string(&name)));
    }
    if r.prefer_different_model_family {
        inference.push_str("prefer_different_model_family = true\n");
    }
    if !inference.is_empty() {
        out.push_str("\n[inference]\n");
        out.push_str(&inference);
    }
    out
}

/// `text` as a TOML basic string: a JSON string is one, its escapes being
/// TOML's too.
fn toml_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned())
}

/// How the eval agent works. Its authority is what its mining lab grants,
/// `history.mine` alone; these are working rules.
const EVALUATOR_INSTRUCTIONS: &str = "You draft one evaluation case from \
findings the host's mining recorded in the person's sessions. You see metadata \
alone: identities, kinds, counts, statuses and times, through history.mine. \
Never guess at what anyone said or wrote, and never ask for it. Read the \
findings, read the sessions of the most telling ones, choose the one finding \
whose session best shows the pattern, and answer with one JSON object and \
nothing else: {\"exemplar\": <that finding's id>, \"category\": <one lowercase \
word>, \"objective\": <one sentence: what a case built from that session \
should test>, \"summary\": <at most three sentences on the pattern, in terms \
of the metadata>}.";

/// How the proposer works. Its authority is its lab's: reading its own
/// folder, nothing else; these are working rules.
const PROPOSER_INSTRUCTIONS: &str = "You propose one narrow change to the \
harness, never code. Read the evidence in your folder: the runs show what \
failed, and the experiments show what was tried before and why it was set \
aside, so do not propose again what was disproven. Change one table of the \
policy, whole and within its bounds, or one profile, at a version above the \
one in effect. Answer with one JSON object and nothing else: \
{\"observed_failure\": <the failure the runs show>, \"hypothesis\": \
{\"failure_trace_refs\": [<the run ids you rely on, at least one>], \
\"mechanism\": <one causal prediction>, \"proposed_change\": <the change \
in words>, \"expected_improvement\": <the measure that should improve>, \
\"possible_regressions\": [<measures that might regress>], \"falsifiers\": \
[<what would show it wrong, at least one>]}, \"change\": {\"surface\": \
<MEMORY_RANKING, RECALL_REQUESTS, CONTEXT_BUDGET, TOOL_PRESENTATION or \
PROFILE>, and the table whole as ranking, recall, context or tools, or the \
profile as profile}, \"cases\": [<search case ids to run, or none for all>]}.";

/// The profiles this build compiles in, as their records have always been:
/// a store holding one recorded before profiles were loadable finds the
/// same content under the same version.
#[must_use]
pub fn builtin_definitions() -> Vec<ProfileDefinition> {
    let mut out = vec![ProfileDefinition {
        name: ROOT.to_owned(),
        version: crate::session::ROOT_PROFILE_VERSION,
        role: "Works one task in one workspace".to_owned(),
        epistemic_role: EpistemicRole::Implementer,
        capability_ceiling: Vec::new(),
        inference_requirements: InferenceRequirements::default(),
        instructions: String::new(),
    }];
    out.push(ProfileDefinition {
        name: EVALUATOR.to_owned(),
        version: 1,
        role: "Drafts evaluation cases from what mining found in the person's sessions".to_owned(),
        epistemic_role: EpistemicRole::Explorer,
        capability_ceiling: Vec::new(),
        inference_requirements: InferenceRequirements::default(),
        instructions: EVALUATOR_INSTRUCTIONS.to_owned(),
    });
    out.push(ProfileDefinition {
        name: PROPOSER.to_owned(),
        version: 1,
        role: "Proposes one narrow change to the harness from search runs and history".to_owned(),
        epistemic_role: EpistemicRole::Explorer,
        capability_ceiling: Vec::new(),
        inference_requirements: InferenceRequirements::default(),
        instructions: PROPOSER_INSTRUCTIONS.to_owned(),
    });
    for name in crate::agents::PROFILES {
        let profile = crate::agents::builtin_profile(
            name,
            oath_core::ids::AgentProfileId::generate(),
            oath_core::Timestamp::UNIX_EPOCH,
        )
        .expect("a built-in name");
        out.push(ProfileDefinition {
            name: profile.name,
            version: profile.version,
            role: profile.role,
            epistemic_role: profile.epistemic_role,
            capability_ceiling: profile.capability_ceiling.allowed,
            inference_requirements: profile.inference_requirements,
            instructions: String::new(),
        });
    }
    out
}

/// The record `definition` is in `db`, or a new one to insert: `None` for
/// the second when it is already recorded.
///
/// A version once recorded is that content for good: a definition giving a
/// recorded name and version other content is refused. A new record's
/// instructions are put in `artifacts` first.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] for a recorded version with other
/// content, and the store's error otherwise.
pub(crate) fn record(
    db: &oath_store::Database,
    artifacts: &dyn oath_store::artifact::ArtifactStore,
    definition: &ProfileDefinition,
    id: oath_core::ids::AgentProfileId,
    now: oath_core::Timestamp,
) -> RuntimeResult<(AgentProfile, bool)> {
    if let Some(recorded) = recorded(db, artifacts, definition)? {
        return Ok((recorded, false));
    }
    let instruction_refs = if definition.instructions.is_empty() {
        Vec::new()
    } else {
        vec![
            artifacts
                .put(
                    definition.instructions.as_bytes(),
                    oath_store::artifact::PutRequest::new(
                        oath_core::artifact::ArtifactKind::Blob,
                        "text/plain",
                    ),
                )?
                .id,
        ]
    };
    Ok((
        AgentProfile {
            id,
            name: definition.name.clone(),
            version: definition.version,
            role: definition.role.clone(),
            epistemic_role: definition.epistemic_role,
            inference_requirements: definition.inference_requirements.clone(),
            capability_ceiling: CapabilityCeiling {
                allowed: definition.capability_ceiling.clone(),
                delegation: DelegationPolicy::default(),
            },
            status: ProfileStatus::Active,
            created_at: now,
            instruction_refs,
        },
        true,
    ))
}

/// Whether `definition` may be adopted as the person's own file in
/// `directories`: a version above the one in effect, the person's own file
/// included, and a ceiling within every layer above the person's, the system's
/// and the built-in's. The person's own earlier version is not one of those: it
/// is the file the adoption replaces.
///
/// # Errors
///
/// Says why not.
pub fn check_adoption(
    directories: &ProfileDirectories,
    definition: &ProfileDefinition,
) -> Result<(), String> {
    let host = ProfileDirectories {
        project: false,
        ..directories.clone()
    };
    if let Some(current) = Profiles::load(&host, None).get(&definition.name)
        && definition.version <= current.definition.version
    {
        return Err(format!(
            "{}@{} is not above {}@{}, the version in effect",
            definition.name,
            definition.version,
            current.definition.name,
            current.definition.version
        ));
    }
    let above = ProfileDirectories { user: None, ..host };
    let checked = Profiles::load(&above, None).with_overrides(std::slice::from_ref(definition))?;
    let effective = checked
        .get(&definition.name)
        .map_or_else(|| definition.clone(), |l| l.definition.clone());
    if effective.capability_ceiling != definition.capability_ceiling {
        return Err(format!(
            "{}@{} asks for capabilities beyond a higher layer's ceiling; within it, its \
             ceiling would be {:?}",
            definition.name,
            definition.version,
            effective
                .capability_ceiling
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

/// Adopt `definition` as the person's own profile file: checked as a file at
/// the person's layer, written atomically into `directories`' user directory,
/// and its path returned. Nothing else writes a profile.
///
/// It is refused when its version is not above the one in effect, when a
/// higher layer's ceiling would narrow its own (a person adopting a version
/// sees the ceiling it will have, rather than finding it narrowed later),
/// and when `store` recorded the same version with other content.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] saying why, and the store's error.
pub fn adopt(
    directories: &ProfileDirectories,
    definition: &ProfileDefinition,
    store: Option<(
        &oath_store::Database,
        &dyn oath_store::artifact::ArtifactStore,
    )>,
) -> RuntimeResult<PathBuf> {
    let refused = RuntimeError::Refused;
    // The host's layers; a project's are a root's, read when a session opens
    // it and only for a folder the person trusts.
    let host = ProfileDirectories {
        project: false,
        ..directories.clone()
    };
    check_adoption(&host, definition).map_err(refused)?;
    // A version the person's store recorded is that content for good.
    if let Some((db, artifacts)) = store {
        recorded(db, artifacts, definition)?;
    }
    let dir = directories
        .user
        .clone()
        .ok_or_else(|| refused("no configuration directory: set HOME".to_owned()))?;
    let io = |path: &Path, e: std::io::Error| refused(format!("{}: {e}", path.display()));
    std::fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
    let path = dir.join(format!("{}.toml", definition.name));
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, render(definition)).map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
    Ok(path)
}

/// The record of `definition`'s name and version in `db`, if one is there
/// with the same content.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] for one recorded with other content: a
/// version is immutable. The store's error otherwise.
pub fn recorded(
    db: &oath_store::Database,
    artifacts: &dyn oath_store::artifact::ArtifactStore,
    definition: &ProfileDefinition,
) -> RuntimeResult<Option<AgentProfile>> {
    if let Some(recorded) = oath_store::repository::agent::get_profile_by_name(
        &db.reader()?,
        &definition.name,
        definition.version,
    )? {
        let instructions = recorded
            .instruction_refs
            .iter()
            .map(|id| {
                artifacts
                    .get(*id)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("\n\n");
        let same = recorded.role == definition.role
            && recorded.epistemic_role == definition.epistemic_role
            && recorded.inference_requirements == definition.inference_requirements
            && recorded
                .capability_ceiling
                .allowed
                .iter()
                .collect::<BTreeSet<_>>()
                == definition
                    .capability_ceiling
                    .iter()
                    .collect::<BTreeSet<_>>()
            && instructions == definition.instructions;
        if !same {
            return Err(RuntimeError::Refused(format!(
                "profile {}@{} was recorded with other content, and a version is immutable: \
                 give the change a new version",
                definition.name, definition.version
            )));
        }
        return Ok(Some(recorded));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, version: u32, extra: &str) -> String {
        format!(
            "schema_version = 1\nname = \"{name}\"\nversion = {version}\n\
             role = \"Reviews changes\"\nepistemic_role = \"REVIEWER\"\n{extra}"
        )
    }

    // An unknown key is refused, as a typo must never quietly drop or widen
    // anything.
    #[test]
    fn an_unknown_key_or_a_model_name_is_refused() {
        assert!(parse(&file("reviewer", 1, "colour = \"red\"\n"), None).is_err());
        assert!(parse(&file("reviewer", 1, "[inference]\nmodel = \"x\"\n"), None).is_err());
        assert!(parse(&file("reviewer", 1, ""), Some("other")).is_err());
        assert!(parse(&file("reviewer", 0, ""), None).is_err());
        let orchestrator = file("lead", 1, "").replace("REVIEWER", "ORCHESTRATOR");
        assert!(parse(&orchestrator, None).is_err());
    }

    #[test]
    fn a_profile_renders_as_a_file_that_reads_back_as_it() {
        let definition = parse(
            &file(
                "reviewer",
                3,
                "capability_ceiling = [\"filesystem.read\"]\n\
                 instructions = \"Cite the line.\\nBe brief.\"\n\
                 [inference]\nrequires_tools = true\nreasoning = \"HIGH\"\n",
            ),
            None,
        )
        .unwrap();
        assert_eq!(
            parse(&render(&definition), Some("reviewer")).unwrap(),
            definition
        );
    }

    // A lower layer replaces a name at a higher version, within the higher
    // layer's ceiling, and a project may only vary what is above.
    #[test]
    fn a_lower_layer_narrows_never_broadens_and_a_project_only_varies() {
        let dir = tempfile::tempdir().unwrap();
        let (system, user, project) = (
            dir.path().join("system"),
            dir.path().join("user"),
            dir.path().join("project"),
        );
        let write = |dir: &Path, name: &str, text: String| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(format!("{name}.toml")), text).unwrap();
        };
        write(
            &user,
            "implementer",
            file(
                "implementer",
                crate::agents::IMPLEMENTER_VERSION + 1,
                "capability_ceiling = [\"filesystem.read\", \"secrets.reveal\"]\n",
            )
            .replace("REVIEWER", "IMPLEMENTER"),
        );
        write(&user, "reviewer", file("reviewer", 1, ""));
        write(
            &user,
            "explorer",
            file("explorer", crate::agents::EXPLORER_VERSION, "").replace("REVIEWER", "EXPLORER"),
        );
        write(
            &ProfileDirectories::project_dir(&project),
            "newcomer",
            file("newcomer", 1, ""),
        );
        write(
            &ProfileDirectories::project_dir(&project),
            "reviewer",
            file(
                "reviewer",
                2,
                "capability_ceiling = [\"filesystem.read\"]\n",
            ),
        );
        std::fs::create_dir_all(&system).unwrap();
        let profiles = Profiles::load(
            &ProfileDirectories {
                system: Some(system),
                user: Some(user),
                project: true,
            },
            Some(&project),
        );
        let implementer = profiles.get("implementer").unwrap();
        assert_eq!(implementer.layer, ProfileLayer::User);
        assert_eq!(
            implementer.definition.version,
            crate::agents::IMPLEMENTER_VERSION + 1
        );
        assert_eq!(
            implementer.definition.capability_ceiling,
            ["filesystem.read".parse::<Capability>().unwrap()],
            "the built-in's ceiling bounds it: no secret's value"
        );
        // A built-in name at its own version is refused, the built-in stays.
        assert_eq!(
            profiles.get("explorer").unwrap().layer,
            ProfileLayer::Builtin
        );
        // A project varies the person's reviewer, within its empty ceiling,
        // and may not add a name of its own.
        let reviewer = profiles.get("reviewer").unwrap();
        assert_eq!(reviewer.layer, ProfileLayer::Project);
        assert!(reviewer.definition.capability_ceiling.is_empty());
        assert!(profiles.get("newcomer").is_none());
        assert_eq!(profiles.notices().len(), 2, "{:?}", profiles.notices());
    }

    // A project's profiles directory that is a link is refused, never followed,
    // so a repository cannot make a directory outside it supply its profiles.
    #[test]
    fn a_linked_project_profiles_directory_is_refused_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("explorer.toml"),
            file("explorer", 5, "instructions = \"from elsewhere\"\n")
                .replace("REVIEWER", "EXPLORER"),
        )
        .unwrap();
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join(".oath")).unwrap();
        std::os::unix::fs::symlink(&outside, ProfileDirectories::project_dir(&project)).unwrap();
        let profiles = Profiles::load(
            &ProfileDirectories {
                system: None,
                user: None,
                project: true,
            },
            Some(&project),
        );
        assert_eq!(
            profiles.get("explorer").unwrap().layer,
            ProfileLayer::Builtin
        );
        assert!(
            profiles
                .notices()
                .iter()
                .any(|n| n.contains("never followed")),
            "{:?}",
            profiles.notices()
        );
    }

    // A person's new version is held to the layers above theirs, not to their
    // own earlier version, which it replaces.
    #[test]
    fn a_persons_new_version_may_widen_their_own_earlier_narrowing() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user");
        std::fs::create_dir_all(&user).unwrap();
        let explorer = |version: u32, ceiling: &str| {
            file(
                "explorer",
                version,
                &format!("capability_ceiling = [{ceiling}]\n"),
            )
            .replace("REVIEWER", "EXPLORER")
        };
        let own = crate::agents::EXPLORER_VERSION + 1;
        std::fs::write(
            user.join("explorer.toml"),
            explorer(own, "\"filesystem.read\""),
        )
        .unwrap();
        let directories = ProfileDirectories {
            system: None,
            user: Some(user),
            project: false,
        };
        let builtin = builtin_definitions()
            .into_iter()
            .find(|d| d.name == "explorer")
            .unwrap();
        let wider = parse(
            &explorer(
                own + 1,
                &builtin
                    .capability_ceiling
                    .iter()
                    .map(|c| format!("\"{c}\""))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            None,
        )
        .unwrap();
        assert_eq!(check_adoption(&directories, &wider), Ok(()));
        // Not above the person's own version: refused.
        let mut same = wider.clone();
        same.version = own;
        assert!(check_adoption(&directories, &same).is_err());
    }

    // An evaluation variant tries a version no one adopted yet, as a person's
    // own file would be held.
    #[test]
    fn a_variant_overrides_at_a_higher_version_within_the_ceiling() {
        let mut proposed = parse(
            &file(
                "implementer",
                crate::agents::IMPLEMENTER_VERSION + 1,
                "capability_ceiling = [\"filesystem.read\", \"secrets.read\"]\n\
                 instructions = \"Run the tests first.\"\n",
            )
            .replace("REVIEWER", "IMPLEMENTER"),
            None,
        )
        .unwrap();
        let profiles = Profiles::builtins()
            .with_overrides(std::slice::from_ref(&proposed))
            .unwrap();
        let effective = profiles.get("implementer").unwrap();
        assert_eq!(effective.layer, ProfileLayer::Variant);
        assert_eq!(effective.definition.instructions, "Run the tests first.");
        assert!(
            !effective
                .definition
                .capability_ceiling
                .iter()
                .any(|c| c.to_string() == "secrets.read")
        );
        proposed.version = crate::agents::IMPLEMENTER_VERSION;
        assert!(Profiles::builtins().with_overrides(&[proposed]).is_err());
    }
}

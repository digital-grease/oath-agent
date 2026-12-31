//! A skill's package, read: a declarative skill's `SKILL.md`, and an
//! executable skill's `skill.toml` and `requirements.txt` beside it.
//!
//! Nothing here grants anything. A recommended capability is a hint shown with
//! the skill; an executable skill's ceiling is the most an invocation may be
//! given, intersected with what its caller holds, never what it is given.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::Capability;
use oath_core::extension::{ExtensionClass, ExtensionIdentity, skill_tool_name, valid_skill_name};
use oath_execution::package::Package;

use crate::frontmatter::{self, Value};
use crate::refusal::Refusal;

/// The longest description. **Provisional**: the Agent Skills format's own
/// bound.
pub const MAX_DESCRIPTION_CHARS: usize = 1024;

/// The largest export schema. **Provisional**: a tool's schema is a few hundred
/// bytes; 16 KiB is far beyond one.
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024;

/// The version of a skill that names none.
pub const UNVERSIONED: &str = "0.0.0";

/// The schema version of `skill.toml` this build reads.
pub const MANIFEST_SCHEMA_VERSION: i64 = 1;

/// A skill, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skill {
    /// Its identity: class, publisher, name, version and digest.
    pub identity: ExtensionIdentity,
    /// What it is for, as its author wrote it.
    pub description: String,
    /// The capabilities it recommends, a hint and never a grant.
    pub recommended_capabilities: Vec<String>,
    /// Its body, after the front matter.
    pub body: String,
    /// The files an agent may load with `skills.activate`'s `reference`: those
    /// under `references/`, `templates/` and `examples/`.
    pub references: Vec<String>,
    /// An executable skill's manifest.
    pub manifest: Option<Manifest>,
}

/// An executable skill's `skill.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Its exports, by name.
    pub exports: Vec<Export>,
    /// The digest of the manifest and `requirements.txt` together, which
    /// names the skill's environment: two skills share one only when both
    /// are identical.
    pub environment_digest: ContentDigest,
    /// What its runner's launch declares it may reach and hold: `network`,
    /// `local_network` and `[env]` ([`crate::declaration`]), shown when a person installs it,
    /// covered by its digest, and asked for at each invocation.
    pub declared: oath_core::extension::LaunchDeclaration,
}

/// One export of an executable skill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Its name within the skill.
    pub name: String,
    /// Its local tool name, `skill.<skill>.<export>`.
    pub local_name: String,
    /// The module it is in, dotted.
    pub module: String,
    /// The function it calls.
    pub function: String,
    /// What it does.
    pub description: String,
    /// Its input schema.
    pub input_schema: serde_json::Value,
    /// Its output schema.
    pub output_schema: serde_json::Value,
    /// The most an invocation may be given.
    pub capability_ceiling: Vec<Capability>,
}

/// A package's digest: its files' relative paths and contents, in byte
/// order, each length-prefixed so no two packages share an encoding.
/// Algorithm-tagged, so is not touched.
#[must_use]
pub fn package_digest(package: &Package) -> ContentDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"oath.extension.package.v1\0");
    for (path, file) in &package.files {
        hasher.update(&(path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update(&(file.bytes.len() as u64).to_le_bytes());
        hasher.update(&file.bytes);
    }
    digest(hasher)
}

fn digest(hasher: blake3::Hasher) -> ContentDigest {
    ContentDigest::new(
        DigestAlgorithm::Blake3,
        hasher.finalize().as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes")
}

/// Read the skill in `package`, found in a directory named `dir_name`, whose
/// publisher defaults to `default_publisher`. `supported` is the set of
/// capabilities the broker enforces, which an export's ceiling must keep to.
///
/// # Errors
///
/// Returns a [`Refusal`] naming what is wrong: the skill is not catalogued.
pub fn read(
    dir_name: &str,
    package: &Package,
    default_publisher: &str,
    supported: &BTreeSet<Capability>,
) -> Result<Skill, Refusal> {
    let source = package
        .get("SKILL.md")
        .ok_or(Refusal::Skill("a skill directory holds a SKILL.md"))?;
    let text =
        std::str::from_utf8(&source.bytes).map_err(|_| Refusal::Skill("SKILL.md is not UTF-8"))?;
    let document = frontmatter::parse(text).map_err(Refusal::FrontMatter)?;
    let field = |key: &str| match document.fields.get(key) {
        Some(Value::Scalar(s)) => Ok(Some(s.as_str())),
        None => Ok(None),
        Some(_) => Err(Refusal::Skill(
            "`name`, `description` and metadata values are strings",
        )),
    };
    let name = field("name")?.ok_or(Refusal::Skill("SKILL.md names no `name`"))?;
    if !valid_skill_name(name) {
        return Err(Refusal::Skill(
            "`name` is 1 to 64 lowercase letters, digits and single hyphens",
        ));
    }
    if name != dir_name {
        return Err(Refusal::Skill("`name` is not its directory's name"));
    }
    let description = field("description")?
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .ok_or(Refusal::Skill("SKILL.md has no `description`"))?;
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(Refusal::Skill(
            "`description` is longer than 1,024 characters",
        ));
    }
    let metadata = match document.fields.get("metadata") {
        None => BTreeMap::new(),
        Some(Value::Map(map)) => map.clone(),
        Some(Value::Scalar(s)) if s.is_empty() => BTreeMap::new(),
        Some(_) => return Err(Refusal::Skill("`metadata` is a mapping of strings")),
    };
    let recommended_capabilities = metadata
        .get("oath/recommended-capabilities")
        .map(|list| {
            list.split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let declared_version = metadata.get("oath/version").map(String::as_str);

    let references = package
        .files
        .keys()
        .filter(|p| {
            ["references/", "templates/", "examples/"]
                .iter()
                .any(|dir| p.starts_with(dir))
        })
        .cloned()
        .collect();

    let (class, publisher, version, manifest) = if package.get("skill.toml").is_some() {
        let (publisher, version, manifest) = read_manifest(name, package, supported)?;
        if declared_version.is_some_and(|v| v != version) {
            return Err(Refusal::Manifest(
                "`oath/version` and `skill.toml`'s version disagree",
            ));
        }
        (
            ExtensionClass::ExecutableSkill,
            publisher,
            version,
            Some(manifest),
        )
    } else {
        let version = declared_version.unwrap_or(UNVERSIONED);
        check_version(version).map_err(|_| Refusal::Skill("`oath/version` is not a version"))?;
        (
            ExtensionClass::DeclarativeSkill,
            default_publisher.to_owned(),
            version.to_owned(),
            None,
        )
    };

    Ok(Skill {
        identity: ExtensionIdentity {
            class,
            publisher,
            name: name.to_owned(),
            version,
            digest: package_digest(package),
        },
        description: description.to_owned(),
        recommended_capabilities,
        body: document.body,
        references,
        manifest,
    })
}

/// A version: dot-separated parts of ASCII letters, digits and `-` or `+`,
/// at most 64 characters. Ordering is not this build's concern: an
/// identity's version is compared for equality only.
fn check_version(version: &str) -> Result<(), ()> {
    let ok = !version.is_empty()
        && version.len() <= 64
        && version.split('.').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '+')
        });
    if ok { Ok(()) } else { Err(()) }
}

/// A publisher label: as a skill name is, so it can stand in `publisher/name`.
fn check_publisher(publisher: &str) -> bool {
    valid_skill_name(publisher)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema_version: i64,
    name: String,
    version: String,
    publisher: String,
    runtime: RawRuntime,
    #[serde(default)]
    exports: Vec<RawExport>,
    /// Its runner's network, read by [`crate::declaration::read`].
    #[serde(default)]
    network: Option<toml::Value>,
    /// Where on its person's own network it may reach, likewise.
    #[serde(default)]
    local_network: Option<toml::Value>,
    /// Its runner's secret references, likewise.
    #[serde(default)]
    env: Option<toml::Value>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuntime {
    language: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExport {
    name: String,
    entrypoint: String,
    description: String,
    input_schema: String,
    output_schema: String,
    #[serde(default)]
    capability_ceiling: Vec<String>,
}

/// `skill.toml` and `requirements.txt`. Unknown keys are refused rather than
/// warned about: a manifest declares what runs, and a key this build ignored
/// could be one its author relied on.
fn read_manifest(
    name: &str,
    package: &Package,
    supported: &BTreeSet<Capability>,
) -> Result<(String, String, Manifest), Refusal> {
    let source = &package
        .get("skill.toml")
        .expect("checked by the caller")
        .bytes;
    let text =
        std::str::from_utf8(source).map_err(|_| Refusal::Manifest("skill.toml is not UTF-8"))?;
    let raw: RawManifest =
        toml::from_str(text).map_err(|_| Refusal::Manifest("skill.toml does not parse"))?;
    if raw.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(Refusal::Manifest("skill.toml's `schema_version` is not 1"));
    }
    if raw.name != name {
        return Err(Refusal::Manifest("skill.toml's `name` is not the skill's"));
    }
    check_version(&raw.version).map_err(|()| Refusal::Manifest("`version` is not a version"))?;
    if !check_publisher(&raw.publisher) {
        return Err(Refusal::Manifest(
            "`publisher` is lowercase letters, digits and single hyphens",
        ));
    }
    if raw.runtime.language != "python" {
        return Err(Refusal::Manifest("`runtime.language` is `python`"));
    }
    if raw.exports.is_empty() {
        return Err(Refusal::Manifest("an executable skill has an export"));
    }
    let declared = crate::declaration::read(
        raw.network.as_ref(),
        raw.local_network.as_ref(),
        raw.env.as_ref(),
    )
    .map_err(|why| why.into_refusal(Refusal::Manifest))?;
    let requirements = package.get("requirements.txt").ok_or(Refusal::Manifest(
        "an executable skill has a requirements.txt",
    ))?;
    check_requirements(&requirements.bytes)?;

    let mut seen = BTreeSet::new();
    let mut exports = Vec::new();
    for raw in raw.exports {
        if !seen.insert(raw.name.clone()) {
            return Err(Refusal::Manifest("two exports share a name"));
        }
        if raw.name.is_empty()
            || !raw
                .name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(Refusal::Manifest(
                "an export's name is lowercase letters, digits and underscores",
            ));
        }
        let local_name = skill_tool_name(name, &raw.name);
        let (module, function) = raw
            .entrypoint
            .split_once(':')
            .ok_or(Refusal::Manifest("an entrypoint is `module:function`"))?;
        if !module.split('.').all(identifier) || !identifier(function) {
            return Err(Refusal::Manifest("an entrypoint is `module:function`"));
        }
        let path = module.replace('.', "/");
        if package.get(&format!("{path}.py")).is_none()
            && package.get(&format!("{path}/__init__.py")).is_none()
        {
            return Err(Refusal::Manifest(
                "an entrypoint's module is not in the package",
            ));
        }
        let description = raw.description.trim();
        if description.is_empty() || description.chars().count() > MAX_DESCRIPTION_CHARS {
            return Err(Refusal::Manifest(
                "an export's description is 1 to 1,024 characters",
            ));
        }
        let mut capability_ceiling = Vec::new();
        for capability in &raw.capability_ceiling {
            let capability = capability.parse::<Capability>().map_err(|_| {
                Refusal::Manifest("a ceiling names a capability that does not parse")
            })?;
            if !supported.contains(&capability) {
                return Err(Refusal::Manifest(
                    "a ceiling names a capability this build does not enforce",
                ));
            }
            capability_ceiling.push(capability);
        }
        exports.push(Export {
            name: raw.name,
            local_name,
            module: module.to_owned(),
            function: function.to_owned(),
            description: description.to_owned(),
            input_schema: schema(package, &raw.input_schema)?,
            output_schema: schema(package, &raw.output_schema)?,
            capability_ceiling,
        });
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"oath.skill.environment.v1\0");
    for part in [source.as_slice(), requirements.bytes.as_slice()] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    Ok((
        raw.publisher,
        raw.version,
        Manifest {
            exports,
            environment_digest: digest(hasher),
            declared,
        },
    ))
}

fn identifier(part: &str) -> bool {
    let mut chars = part.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A schema file, within the package, at most [`MAX_SCHEMA_BYTES`], parsed
/// as a JSON object, and walked as an MCP tool's is before it is kept for a
/// model ([`crate::schema::walk`]): one breaking a rule cutting cannot meet
/// refuses the skill.
fn schema(package: &Package, path: &str) -> Result<serde_json::Value, Refusal> {
    if path.starts_with('/')
        || path
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(Refusal::Manifest(
            "a schema path is relative and within the package",
        ));
    }
    let file = package.get(path).ok_or(Refusal::Manifest(
        "a schema named by skill.toml is not in the package",
    ))?;
    if file.bytes.len() > MAX_SCHEMA_BYTES {
        return Err(Refusal::Manifest("a schema is larger than 16 KiB"));
    }
    let value: serde_json::Value = serde_json::from_slice(&file.bytes)
        .map_err(|_| Refusal::Manifest("a schema is not JSON"))?;
    if !value.is_object() {
        return Err(Refusal::Manifest("a schema is a JSON object"));
    }
    crate::schema::walk(&value).map_err(|refusal| Refusal::Manifest(refusal.message()))
}

/// `requirements.txt` is hash-locked: every requirement carries `--hash=`, and
/// nothing else is said there. An option line could point the installer at
/// another index, another file or a local path; `uv`'s `--require-hashes` would
/// refuse an unhashed requirement too, but the skill is refused here first,
/// before any person is asked to install it.
fn check_requirements(bytes: &[u8]) -> Result<(), Refusal> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Refusal::Manifest("requirements.txt is not UTF-8"))?;
    let mut logical = String::new();
    let mut requirements = Vec::new();
    for line in text.lines() {
        let line = line.split(" #").next().unwrap_or(line).trim_end();
        if let Some(continued) = line.strip_suffix('\\') {
            logical.push_str(continued);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        let entry = std::mem::take(&mut logical);
        let entry = entry.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        requirements.push(entry.to_owned());
    }
    for entry in &requirements {
        if entry.starts_with('-') {
            return Err(Refusal::Manifest(
                "requirements.txt holds requirements only, never an option",
            ));
        }
        if !entry
            .split_whitespace()
            .any(|w| w.starts_with("--hash=sha256:"))
        {
            return Err(Refusal::Manifest(
                "every requirement in requirements.txt carries a sha256 `--hash`",
            ));
        }
        let spec = entry.split_whitespace().next().unwrap_or("");
        if !spec.contains("==") || spec.contains('@') || spec.contains("://") {
            return Err(Refusal::Manifest(
                "every requirement is pinned with `==` to a released version",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_execution::package::PackageFile;

    fn package(files: &[(&str, &str)]) -> Package {
        Package {
            files: files
                .iter()
                .map(|(p, c)| {
                    (
                        (*p).to_owned(),
                        PackageFile {
                            bytes: c.as_bytes().to_vec(),
                            mode: 0o644,
                        },
                    )
                })
                .collect(),
        }
    }

    fn supported() -> BTreeSet<Capability> {
        ["filesystem.read", "filesystem.write"]
            .iter()
            .map(|c| c.parse().unwrap())
            .collect()
    }

    const SKILL: &str = "---\nname: release-review\ndescription: Review a release.\nmetadata:\n  oath/recommended-capabilities: filesystem.read, process.exec\n---\nBody.\n";

    // A declarative skill's identity, hints and references.
    #[test]
    fn a_declarative_skill_is_read() {
        let skill = read(
            "release-review",
            &package(&[
                ("SKILL.md", SKILL),
                ("references/checklist.md", "c"),
                ("scripts/run.sh", "s"),
            ]),
            "user",
            &supported(),
        )
        .unwrap();
        assert_eq!(skill.identity.class, ExtensionClass::DeclarativeSkill);
        assert_eq!(skill.identity.qualified(), "user/release-review@0.0.0");
        assert_eq!(
            skill.recommended_capabilities,
            ["filesystem.read", "process.exec"]
        );
        assert_eq!(skill.references, ["references/checklist.md"]);
        assert_eq!(skill.body, "Body.\n");
        assert!(skill.manifest.is_none());
    }

    // The digest is over every file's path and content, so any change to either
    // is a new digest.
    #[test]
    fn a_skills_digest_changes_with_any_file_or_path() {
        let base = package(&[("SKILL.md", SKILL), ("references/a.md", "a")]);
        let content = package(&[("SKILL.md", SKILL), ("references/a.md", "b")]);
        let renamed = package(&[("SKILL.md", SKILL), ("references/b.md", "a")]);
        let digests: BTreeSet<String> = [&base, &content, &renamed]
            .iter()
            .map(|p| package_digest(p).to_string())
            .collect();
        assert_eq!(digests.len(), 3);
        assert_eq!(package_digest(&base), package_digest(&base.clone()));
        assert!(package_digest(&base).to_string().starts_with("blake3:"));
    }

    // A skill that names itself wrongly, or breaks the format's bounds, is not
    // catalogued.
    #[test]
    fn a_skill_that_breaks_the_format_is_refused() {
        let s = supported();
        for (why, dir, text) in [
            ("wrong dir", "other", SKILL.to_owned()),
            ("bad name", "Bad", SKILL.replace("release-review", "Bad")),
            (
                "no description",
                "release-review",
                "---\nname: release-review\n---\n".to_owned(),
            ),
            (
                "long description",
                "release-review",
                format!(
                    "---\nname: release-review\ndescription: {}\n---\n",
                    "x".repeat(1025)
                ),
            ),
            (
                "metadata list",
                "release-review",
                "---\nname: release-review\ndescription: d\nmetadata:\n  - a\n---\n".to_owned(),
            ),
        ] {
            assert!(
                read(dir, &package(&[("SKILL.md", &text)]), "user", &s).is_err(),
                "{why}"
            );
        }
        assert!(
            read(
                "release-review",
                &package(&[("README.md", "x")]),
                "user",
                &s
            )
            .is_err()
        );
    }

    fn executable(manifest: &str, requirements: &str) -> Package {
        package(&[
            (
                "SKILL.md",
                "---\nname: release-audit\ndescription: Audit a release.\n---\n",
            ),
            ("skill.toml", manifest),
            ("requirements.txt", requirements),
            ("release_audit.py", "def audit(x): return x\n"),
            ("schemas/in.json", "{\"type\": \"object\"}"),
            ("schemas/out.json", "{\"type\": \"object\"}"),
        ])
    }

    const MANIFEST: &str = "schema_version = 1\nname = \"release-audit\"\nversion = \"1.3.0\"\npublisher = \"acme\"\n[runtime]\nlanguage = \"python\"\n[[exports]]\nname = \"audit\"\nentrypoint = \"release_audit:audit\"\ndescription = \"Audit a release for readiness.\"\ninput_schema = \"schemas/in.json\"\noutput_schema = \"schemas/out.json\"\ncapability_ceiling = [\"filesystem.read\"]\n";

    const REQUIREMENTS: &str = "packaging==24.1 \\\n    --hash=sha256:5b8f2217dbdbd2f7f384c41c628544e6d52f2d0f53c6d0c3ea61aa5d1d7ff124\n";

    // An executable skill's manifest, exports and environment.
    #[test]
    fn an_executable_skill_is_read() {
        let skill = read(
            "release-audit",
            &executable(MANIFEST, REQUIREMENTS),
            "user",
            &supported(),
        )
        .unwrap();
        assert_eq!(skill.identity.class, ExtensionClass::ExecutableSkill);
        assert_eq!(skill.identity.qualified(), "acme/release-audit@1.3.0");
        let manifest = skill.manifest.unwrap();
        assert_eq!(manifest.exports[0].local_name, "skill.release_audit.audit");
        assert_eq!(manifest.exports[0].module, "release_audit");
        assert_eq!(
            manifest.exports[0].capability_ceiling,
            ["filesystem.read".parse::<Capability>().unwrap()]
        );
    }

    // An export's schemas pass the walk an MCP tool's does, installed from a
    // package the person enabled or not: what cutting meets is kept cut, an
    // example is dropped, and one cutting cannot bound refuses the skill.
    #[test]
    fn an_exports_schemas_pass_the_walk_an_mcp_tools_do() {
        let with = |input: &str| {
            let mut files = vec![
                (
                    "SKILL.md",
                    "---\nname: release-audit\ndescription: Audit a release.\n---\n",
                ),
                ("skill.toml", MANIFEST),
                ("requirements.txt", REQUIREMENTS),
                ("release_audit.py", "def audit(x): return x\n"),
                ("schemas/out.json", "{\"type\": \"object\"}"),
            ];
            files.push(("schemas/in.json", input));
            read("release-audit", &package(&files), "user", &supported())
        };
        let long = "word ".repeat(100);
        let skill = with(&format!(
            "{{\"type\": \"object\", \"examples\": [{{\"x\": 1}}], \"properties\": \
             {{\"x\": {{\"type\": \"integer\", \"description\": \"{long}\"}}}}}}"
        ))
        .unwrap();
        let schema = &skill.manifest.unwrap().exports[0].input_schema;
        assert!(schema.get("examples").is_none());
        assert!(
            schema["properties"]["x"]["description"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 200
        );
        assert!(
            with("{\"type\": \"object\", \"properties\": {\"two words\": {}}}").is_err(),
            "a property name cutting cannot meet"
        );
    }

    // An executable skill's manifest declares its runner's network and secret
    // references, and the package's digest, which a person installs and a
    // project's enable is at, covers them: a changed declaration is a new
    // digest and a new environment.
    #[test]
    fn a_manifests_declaration_is_read_and_its_digest_covers_it() {
        // The keys are top-level, so they go before the first table.
        let declaring = MANIFEST.replacen(
            "[runtime]",
            "network = [\"api.example.com:443\"]\n[env]\nTOKEN = \"gh-token\"\n[runtime]",
            1,
        );
        let skill = read(
            "release-audit",
            &executable(&declaring, REQUIREMENTS),
            "user",
            &supported(),
        )
        .unwrap();
        let manifest = skill.manifest.as_ref().unwrap();
        assert_eq!(
            manifest.declared.network[0].to_string(),
            "api.example.com:443"
        );
        assert_eq!(manifest.declared.env["TOKEN"], "gh-token");
        let plain = read(
            "release-audit",
            &executable(MANIFEST, REQUIREMENTS),
            "user",
            &supported(),
        )
        .unwrap();
        assert!(plain.manifest.as_ref().unwrap().declared.is_empty());
        assert_ne!(skill.identity.digest, plain.identity.digest);
        assert_ne!(
            manifest.environment_digest,
            plain.manifest.unwrap().environment_digest
        );
        // A manifest never defines a binding.
        let defining = MANIFEST.replacen(
            "[runtime]",
            "[env.TOKEN]\nkeyring = { service = \"oath\", account = \"gh\" }\n[runtime]",
            1,
        );
        assert!(
            read(
                "release-audit",
                &executable(&defining, REQUIREMENTS),
                "user",
                &supported()
            )
            .is_err()
        );
    }

    // The environment's digest is the manifest's and the requirements', so a
    // change to the skill's code alone keeps it, and a change to either file is
    // a new environment.
    #[test]
    fn an_environment_is_named_by_its_manifest_and_requirements() {
        let env = |p: &Package| {
            read("release-audit", p, "user", &supported())
                .unwrap()
                .manifest
                .unwrap()
                .environment_digest
        };
        let base = executable(MANIFEST, REQUIREMENTS);
        let mut code = base.clone();
        code.files.get_mut("release_audit.py").unwrap().bytes =
            b"def audit(x): return 1\n".to_vec();
        assert_eq!(env(&base), env(&code));
        let other = executable(&MANIFEST.replace("1.3.0", "1.3.1"), REQUIREMENTS);
        assert_ne!(env(&base), env(&other));
    }

    // A requirement without a hash, an option line, or an unpinned or direct
    // reference refuses the skill before anyone is asked to install it; and a
    // ceiling this build does not enforce is refused.
    #[test]
    fn an_unlocked_or_overreaching_executable_skill_is_refused() {
        let s = supported();
        for (why, manifest, requirements) in [
            (
                "unhashed",
                MANIFEST.to_owned(),
                "packaging==24.1\n".to_owned(),
            ),
            (
                "index",
                MANIFEST.to_owned(),
                format!("--index-url https://example.invalid/simple\n{REQUIREMENTS}"),
            ),
            (
                "unpinned",
                MANIFEST.to_owned(),
                REQUIREMENTS.replace("packaging==24.1", "packaging>=24"),
            ),
            (
                "direct",
                MANIFEST.to_owned(),
                REQUIREMENTS.replace("packaging==24.1", "packaging @ https://x/y.whl"),
            ),
            (
                "ceiling",
                MANIFEST.replace("filesystem.read\"]", "network.http\"]"),
                REQUIREMENTS.to_owned(),
            ),
            (
                "module",
                MANIFEST.replace("release_audit:audit", "missing:audit"),
                REQUIREMENTS.to_owned(),
            ),
            (
                "schema escape",
                MANIFEST.replace("schemas/in.json", "../in.json"),
                REQUIREMENTS.to_owned(),
            ),
            (
                "unknown key",
                format!("{MANIFEST}license = \"MIT\"\n"),
                REQUIREMENTS.to_owned(),
            ),
            (
                "language",
                MANIFEST.replace("\"python\"", "\"node\""),
                REQUIREMENTS.to_owned(),
            ),
        ] {
            assert!(
                read(
                    "release-audit",
                    &executable(&manifest, &requirements),
                    "user",
                    &s
                )
                .is_err(),
                "{why}"
            );
        }
    }
}

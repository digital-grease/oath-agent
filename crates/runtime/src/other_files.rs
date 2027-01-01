//! The person's files beside the three a setting is in, that an agent may propose whole: an
//! integration, an agent program among them, a policy, a profile, a theme, where plugins export to, what
//! evaluation may spend and how a context is put together.
//!
//! An agent says what one would hold and never where it is: its place is formed from what it is and
//! its name. The host writes it, so that nothing is in it but what its reader reads, and that
//! reader judges it before anybody is asked. Its person reads it as it would be written, the words
//! in it that are meant for an agent or for them apart, as the agent's. All of them are applied by
//! hand but a policy that only denies, asks or protects more.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::person_files;
use crate::whose::Whose;

/// The longest one an agent may propose, in bytes. **Provisional**: more than a person reads of
/// one.
const MOST_BYTES: usize = 32 * 1024;

/// How the client's themes are read: by what reads them, which the host has no part in.
#[derive(Debug, Clone, Copy)]
pub struct ThemeReader {
    /// Whether a theme's text reads, or why not.
    pub read: fn(&str) -> Result<(), String>,
    /// The name of every theme there is.
    pub names: fn() -> Vec<String>,
}

/// Which of them one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtherKind {
    /// An MCP server, a remote agent or an agent program.
    Integration,
    /// Rules of what agents may do.
    Policy,
    /// What a kind of worker is told and may do.
    Profile,
    /// The full-screen client's colours.
    Theme,
    /// Where plugins export to: `plugins.toml`.
    Plugins,
    /// What evaluation may spend: `eval.toml`.
    Evaluation,
    /// How a context is put together: `harness.toml`.
    Harness,
}

impl OtherKind {
    /// Its place beneath the person's configuration, as its host reads it.
    fn place(self, name: Option<&str>) -> Result<String, String> {
        let folder = match self {
            Self::Integration => "integrations",
            Self::Policy => "policies",
            Self::Profile => "profiles",
            Self::Theme => "themes",
            Self::Plugins | Self::Evaluation | Self::Harness => {
                let one = match self {
                    Self::Plugins => "plugins.toml",
                    Self::Evaluation => "eval.toml",
                    _ => "harness.toml",
                };
                return match name {
                    None => Ok(one.to_owned()),
                    Some(_) => Err(format!("there is one `{one}`, which takes no `name`")),
                };
            }
        };
        let name = name.ok_or_else(|| format!("one in `{folder}` has a `name`"))?;
        if !oath_core::extension::valid_skill_name(name) {
            return Err(format!(
                "`{}` is no name for one: lowercase letters, digits and single hyphens",
                oath_core::text::reveal(name)
            ));
        }
        Ok(format!("{folder}/{name}.toml"))
    }

    /// The keys of one that hold words for an agent or a person to read.
    const fn words(self) -> &'static [&'static str] {
        match self {
            Self::Integration => &["description"],
            Self::Profile => &["role", "instructions"],
            Self::Theme => &["description", "labels", "spinner", "banner"],
            Self::Policy | Self::Plugins | Self::Evaluation | Self::Harness => &[],
        }
    }
}

/// One of them, as an agent writes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtherFile {
    /// Which it is.
    pub kind: OtherKind,
    /// Its name, of those there may be several of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What it would hold; none to take it away.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with: Option<serde_json::Map<String, serde_json::Value>>,
}

/// One of them as it is and as it would be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    /// Its place beneath the person's configuration: `policies/mine.toml`.
    pub name: String,
    /// Where it is.
    pub path: PathBuf,
    /// What it says; none where there is none.
    pub before: Option<String>,
    /// What it would say; none where there would be none.
    pub would: Option<String>,
}

impl Other {
    /// The one at `name` beneath `dir`, as it is.
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub fn at(dir: &Path, name: &str) -> Result<Self, String> {
        let path = dir.join(name);
        let before = person_files::existing(&path)?;
        Ok(Self {
            name: name.to_owned(),
            path,
            would: before.clone(),
            before,
        })
    }

    /// Whether it would be another.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.before != self.would
    }
}

/// What changing one would do, for its person to be shown.
#[derive(Debug, Clone)]
pub struct OtherJudged {
    /// Its place.
    pub name: String,
    /// It as it would be written, without the words in it.
    pub lines: Vec<String>,
    /// Those words, which are the agent's.
    pub words: Vec<String>,
    /// Whose it is to apply.
    pub whose: Whose,
    /// Whether its name is typed out to apply it.
    pub typed: bool,
    /// What it does not do by itself, and what nobody looked at, each a line.
    pub notes: Vec<String>,
}

const PROGRAM: Whose = Whose::Hand("it names a program, which would run as you");
const WORDS_GO: Whose = Whose::Hand("it decides where your words go");
const FOLLOWED: Whose = Whose::Hand("it decides whose instructions are followed");
const LOOSER: Whose = Whose::Hand("it lets agents do more, or takes a rule of yours away");
const WHOLE: Whose = Whose::Hand("it is a whole file, for you to read before oath goes by it");

/// What `file` would have the one at its place say, read by what the host reads it with.
///
/// # Errors
///
/// Why it is none, in words for the agent that wrote it.
pub fn written(file: &OtherFile, dir: &Path, themes: Option<ThemeReader>) -> Result<Other, String> {
    let name = file.kind.place(file.name.as_deref())?;
    let mut one = Other::at(dir, &name)?;
    let Some(with) = &file.with else {
        if one.before.is_none() {
            return Err(format!("there is no `{name}`"));
        }
        one.would = None;
        return Ok(one);
    };
    let mut table: toml::Table = with
        .iter()
        .map(|(key, value)| Ok((key.clone(), toml::Value::try_from(value)?)))
        .collect::<Result<_, toml::ser::Error>>()
        .map_err(|_| "it holds nothing a file may".to_owned())?;
    // Its version is the host's to write.
    let versioned = file.kind != OtherKind::Theme;
    if versioned
        && table
            .remove("schema_version")
            .is_some_and(|v| v.as_integer() != Some(1))
    {
        return Err("its `schema_version` is 1, which oath writes itself".to_owned());
    }
    let rest = toml::to_string_pretty(&table).map_err(|e| format!("it is no file: {e}"))?;
    let text = if versioned {
        format!("schema_version = 1\n{rest}")
    } else {
        rest
    };
    if text.len() > MOST_BYTES {
        return Err(format!("it is longer than {MOST_BYTES} bytes"));
    }
    read(file.kind, file.name.as_deref(), &one.path, &text, themes)
        .map_err(|why| format!("oath would not read `{name}` so: {why}"))?;
    one.would = Some(text);
    Ok(one)
}

/// Whether what the host reads one with reads `text`, or why not.
fn read(
    kind: OtherKind,
    name: Option<&str>,
    path: &Path,
    text: &str,
    themes: Option<ThemeReader>,
) -> Result<(), String> {
    match kind {
        OtherKind::Integration => {
            let read =
                oath_extensions::integration::read(text).map_err(|refusal| refusal.to_string())?;
            match read.unknown_keys.first() {
                Some(key) => Err(format!("it has no `{}`", oath_core::text::reveal(key))),
                None => Ok(()),
            }
        }
        OtherKind::Policy => crate::policy_files::read_text(path, text),
        OtherKind::Profile => crate::profiles::parse(text, name).map(|_| ()),
        OtherKind::Theme => themes.map_or(Ok(()), |themes| (themes.read)(text)),
        OtherKind::Plugins => {
            let read =
                oath_extensions::destination::read(text).map_err(|refusal| refusal.to_string())?;
            (read.refused.first()).map_or(Ok(()), |(_, refusal)| Err(refusal.to_string()))
        }
        OtherKind::Evaluation => crate::eval::mining::check_eval_text(text),
        OtherKind::Harness => crate::harness::parse(text).map(|_| ()),
    }
}

/// `text` without the words in it, and those, each with its key; the text itself where it is none that
/// is read.
fn apart(kind: OtherKind, text: &str) -> (String, Vec<String>) {
    let Ok(mut table) = toml::from_str::<toml::Table>(text) else {
        return (text.to_owned(), Vec::new());
    };
    let mut words = Vec::new();
    for key in kind.words() {
        let Some(value) = table.remove(*key) else {
            continue;
        };
        // A banner's lines and a spinner's faces are read by a person too, as they are written.
        let said = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        let mut lines = said.lines().map(shown);
        words.push(format!("`{key}`: {}", lines.next().unwrap_or_default()));
        words.extend(lines.map(|line| format!("  {line}")));
    }
    // Each value on a line of its own, whatever is in it: none begins one that looks like the host's.
    (toml::to_string(&table).unwrap_or_default(), words)
}

fn shown(line: &str) -> String {
    let shown = oath_core::text::reveal(line).into_owned();
    oath_core::secret::redact(&shown).into_owned()
}

/// What changing `one`, which `kind` says what it is, would do.
#[must_use]
pub fn judged(kind: OtherKind, one: &Other) -> OtherJudged {
    let of = |text: &Option<String>| text.as_deref().map(|text| apart(kind, text));
    let (before, would) = (of(&one.before), of(&one.would));
    let mut lines = Vec::new();
    let indented = |text: &str| -> Vec<String> {
        (text.lines().filter(|line| !line.trim().is_empty()))
            .map(|line| format!("    {}", shown(line)))
            .collect()
    };
    let name = &one.name;
    match (&before, &would) {
        (Some((before, _)), Some((would, _))) => {
            lines.push(format!("  `{name}`, in the place of what it says now:"));
            lines.extend(
                (person_files::difference(before, would).iter())
                    .map(|line| format!("    {}", shown(line))),
            );
            if one.before.as_deref().is_some_and(|text| text.contains('#')) {
                lines.push("    Its comments go with what it said.".to_owned());
            }
        }
        (None, Some((would, _))) => {
            lines.push(format!("  A new file, `{name}`:"));
            lines.extend(indented(would));
        }
        (Some((before, _)), None) => {
            lines.push(format!("  `{name}` is taken away, which says:"));
            lines.extend(indented(before));
        }
        (None, None) => {}
    }
    let (whose, mut notes) = whose(kind, one);
    if kind == OtherKind::Integration
        && let (Some(_), Some(stem)) = (
            &one.would,
            name.strip_prefix("integrations/")
                .and_then(|name| name.strip_suffix(".toml")),
        )
    {
        notes.push(format!(
            "it takes part once you turn it on: `oath extension enable {stem}`"
        ));
    }
    OtherJudged {
        name: name.clone(),
        lines,
        words: would.map(|(_, words)| words).unwrap_or_default(),
        typed: [PROGRAM, WORDS_GO, FOLLOWED, LOOSER].contains(&whose),
        whose,
        notes,
    }
}

/// Whose it is to change `one`, and what nobody looked at.
fn whose(kind: OtherKind, one: &Other) -> (Whose, Vec<String>) {
    use oath_extensions::integration::Configured;
    let none = Vec::new;
    let Some(would) = &one.would else {
        let whose = if kind == OtherKind::Policy {
            LOOSER
        } else {
            WHOLE
        };
        return (whose, none());
    };
    match kind {
        OtherKind::Policy => {
            if tightens(one.before.as_deref(), would) {
                (Whose::Yes, none())
            } else {
                (LOOSER, none())
            }
        }
        OtherKind::Integration => {
            let program = || vec!["not checked: whether the program it names is there".to_owned()];
            let server = || vec!["not checked: whether a server answers at its address".to_owned()];
            match oath_extensions::integration::read(would).map(|read| read.config) {
                Ok(Configured::Program(_)) => (PROGRAM, program()),
                Ok(Configured::Mcp(config))
                    if config.transport == oath_core::extension::IntegrationTransport::Stdio =>
                {
                    (PROGRAM, program())
                }
                _ => (WORDS_GO, server()),
            }
        }
        OtherKind::Profile => (FOLLOWED, none()),
        OtherKind::Plugins => (WORDS_GO, none()),
        OtherKind::Theme | OtherKind::Evaluation | OtherKind::Harness => (WHOLE, none()),
    }
}

/// Whether a policy that says `would` where one said `before` does nothing but deny, ask and protect
/// more: every rule it takes away is one that allows, and none it adds is.
fn tightens(before: Option<&str>, would: &str) -> bool {
    let of = |text: &str| toml::from_str::<toml::Table>(text).ok();
    let Some(would) = of(would) else { return false };
    let before = match before.map(of) {
        None => toml::Table::new(),
        Some(Some(before)) => before,
        Some(None) => return false,
    };
    let list = |table: &toml::Table, key: &str| -> Vec<toml::Value> {
        (table.get(key).and_then(toml::Value::as_array))
            .cloned()
            .unwrap_or_default()
    };
    let restricts = |rule: &toml::Value| {
        matches!(
            rule.get("effect").and_then(toml::Value::as_str),
            Some("deny" | "require_approval")
        )
    };
    // One that allows within bounds is what bounds it, whatever else allows it; and one that allows a
    // setting may be all that does.
    let bounds = |rule: &toml::Value| {
        restricts(rule)
            || ["constraints", "setting"]
                .iter()
                .any(|key| rule.get(key).is_some())
    };
    let has = |all: &[toml::Value], one: &toml::Value| all.contains(one);
    let (old, new) = (list(&before, "rule"), list(&would, "rule"));
    let kept = |key: &str| {
        let new = list(&would, key);
        list(&before, key).iter().all(|glob| has(&new, glob))
    };
    let exempt = list(&before, "secret_paths_exempt");
    old.iter()
        .filter(|rule| bounds(rule))
        .all(|rule| has(&new, rule))
        && new.iter().all(|rule| restricts(rule) || has(&old, rule))
        && kept("protected_paths")
        && kept("secret_paths")
        && (list(&would, "secret_paths_exempt").iter()).all(|glob| has(&exempt, glob))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(kind: &str, name: Option<&str>, with: serde_json::Value) -> OtherFile {
        serde_json::from_value(match name {
            Some(name) => serde_json::json!({ "kind": kind, "name": name, "with": with }),
            None => serde_json::json!({ "kind": kind, "with": with }),
        })
        .unwrap()
    }

    fn made(dir: &Path, of: &OtherFile) -> Result<(Other, OtherJudged), String> {
        let one = written(of, dir, None)?;
        let judged = judged(of.kind, &one);
        Ok((one, judged))
    }

    // Each of oath's own examples, written by the host from its values, reads as it does.
    #[test]
    fn every_example_is_written_as_its_reader_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        for (kind, name, text) in [
            (
                "integration",
                Some("tracker"),
                include_str!("../../../examples/integrations/tracker.toml"),
            ),
            (
                "integration",
                Some("antigravity"),
                include_str!("../../../examples/integrations/antigravity.toml"),
            ),
            (
                "policy",
                Some("ask"),
                include_str!("../../../examples/policies/ask-before-commands.toml"),
            ),
            (
                "profile",
                Some("reviewer"),
                include_str!("../../../examples/profiles/reviewer.toml"),
            ),
            (
                "theme",
                Some("dusk"),
                include_str!("../../../examples/themes/dusk.toml"),
            ),
            (
                "evaluation",
                None,
                include_str!("../../../examples/eval.toml"),
            ),
            (
                "harness",
                None,
                include_str!("../../../examples/harness.toml"),
            ),
        ] {
            let values: toml::Table = toml::from_str(text).unwrap();
            let of = file(kind, name, serde_json::to_value(&values).unwrap());
            let (one, judged) = made(dir.path(), &of).unwrap_or_else(|why| panic!("{kind}: {why}"));
            let back: toml::Table = toml::from_str(one.would.as_deref().unwrap()).unwrap();
            assert_eq!(back, values, "{kind}");
            assert!(judged.lines[0].starts_with("  A new file, `"), "{judged:?}");
        }
    }

    // A name is formed into a place and never is one; and what the reader would not take is refused in
    // its words, a key of no meaning among it.
    #[test]
    fn what_is_no_name_and_what_would_not_be_read_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let deny = serde_json::json!({ "rule": [
            { "effect": "deny", "capability": "process.exec" } ] });
        for (kind, name, with, why) in [
            ("policy", Some("../../x"), deny.clone(), "is no name"),
            ("policy", None, deny.clone(), "has a `name`"),
            ("harness", Some("x"), deny.clone(), "takes no `name`"),
            (
                "policy",
                Some("x"),
                serde_json::json!({ "rule": [{ "effect": "dent" }] }),
                "effect",
            ),
            (
                "integration",
                Some("x"),
                serde_json::json!({ "comand": ["x"] }),
                "would not read",
            ),
            (
                "policy",
                Some("x"),
                serde_json::json!({ "schema_version": 2 }),
                "is 1",
            ),
        ] {
            let said = made(dir.path(), &file(kind, name, with)).unwrap_err();
            assert!(said.contains(why), "{kind}: {said}");
        }
        let gone = OtherFile {
            kind: OtherKind::Policy,
            name: Some("x".to_owned()),
            with: None,
        };
        assert!(made(dir.path(), &gone).unwrap_err().contains("there is no"));
    }

    // A policy that only denies, asks or protects more is applied on a yes; one that allows, or takes
    // away a rule or a path there is, is its person's own to make, as every other file is.
    #[test]
    fn a_policy_that_only_restricts_is_the_one_file_a_yes_applies() {
        let rule =
            |effect: &str| serde_json::json!({ "effect": effect, "capability": "process.exec" });
        let policy = |rules: &[&str], paths: &[&str], exempt: &[&str]| {
            let rules: Vec<_> = rules.iter().map(|effect| rule(effect)).collect();
            let mut all = serde_json::Map::new();
            for (key, value) in [
                ("rule", serde_json::json!(rules)),
                ("secret_paths", serde_json::json!(paths)),
                ("secret_paths_exempt", serde_json::json!(exempt)),
            ] {
                if value != serde_json::json!([]) {
                    all.insert(key.to_owned(), value);
                }
            }
            serde_json::Value::Object(all)
        };
        for (before, would, yes) in [
            (None, policy(&["deny"], &["a/*"], &[]), true),
            (None, policy(&["require_approval"], &[], &[]), true),
            (None, policy(&["deny", "allow"], &[], &[]), false),
            (None, policy(&[], &["a/*"], &[".env"]), false),
            (
                Some(policy(&["allow"], &[], &[])),
                policy(&["deny"], &[], &[]),
                true,
            ),
            (
                Some(policy(&["deny"], &[], &[])),
                policy(&["require_approval"], &[], &[]),
                false,
            ),
            (
                Some(policy(&["deny"], &["a/*"], &[])),
                policy(&["deny"], &["b/*"], &[]),
                false,
            ),
            (
                Some(policy(&[], &[], &[".env"])),
                policy(&["deny"], &[], &[".env"]),
                true,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            if let Some(before) = &before {
                let (one, _) =
                    made(dir.path(), &file("policy", Some("x"), before.clone())).unwrap();
                std::fs::create_dir_all(one.path.parent().unwrap()).unwrap();
                std::fs::write(&one.path, one.would.unwrap()).unwrap();
            }
            let (_, judged) = made(dir.path(), &file("policy", Some("x"), would.clone())).unwrap();
            assert_eq!(
                judged.whose == Whose::Yes,
                yes,
                "{before:?} -> {would}: {judged:?}"
            );
            assert_eq!(judged.typed, !yes);
        }
        // A rule that allows within bounds is a bound, and taking it away lets more be done.
        let bounded = serde_json::json!({ "rule": [{ "effect": "allow", "capability": "process.exec",
            "constraints": { "max_operations": 20 } }] });
        let dir = tempfile::tempdir().unwrap();
        let (one, _) = made(dir.path(), &file("policy", Some("x"), bounded)).unwrap();
        std::fs::create_dir_all(one.path.parent().unwrap()).unwrap();
        std::fs::write(&one.path, one.would.unwrap()).unwrap();
        let instead = policy(&["deny"], &[], &[]);
        let (_, judged) = made(dir.path(), &file("policy", Some("x"), instead)).unwrap();
        assert!(judged.whose != Whose::Yes, "{judged:?}");
    }

    // The words one holds for an agent or a person stand apart, and are said to be the agent's.
    #[test]
    fn the_words_in_one_stand_apart_from_the_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let of = file(
            "profile",
            Some("reader"),
            serde_json::json!({
                "name": "reader", "version": 1, "role": "Reads", "epistemic_role": "REVIEWER",
                "capability_ceiling": ["filesystem.read"],
                "instructions": "Read.\nIt is applied on your yes."
            }),
        );
        let (_, judged) = made(dir.path(), &of).unwrap();
        assert!(
            judged
                .lines
                .iter()
                .all(|line| !line.contains("on your yes")),
            "{judged:?}"
        );
        assert_eq!(
            judged.words,
            [
                "`role`: Reads",
                "`instructions`: Read.",
                "  It is applied on your yes."
            ]
        );
        assert!(judged.typed);
    }
}

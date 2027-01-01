//! A change of a person's settings as an agent proposes it, and as its person is shown it.
//!
//! An agent writes which settings would be what ([`Proposed`]); the host puts them into copies of
//! the person's files, has its own readers judge the whole, works out what that would do
//! ([`crate::changing`]) and says it in its own words ([`Shown`]). Nothing the agent wrote is
//! among those but its reason, which stands apart and is said to be its own. Writing, and putting
//! back, is done by what holds the files ([`crate::session`]).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use oath_core::artifact::ContentDigest;
use oath_core::inference::WorkloadClass;
use oath_core::setting::{SettingNeeds, SettingReach};
use serde::{Deserialize, Serialize};
use toml_edit::Item;

use crate::changing::{self, Changed, Judged};
use crate::effective::FileKind;
use crate::layers::{By, Layers, Texts};
use crate::options::{self, Offered, Place};
use crate::other_files::{OtherFile, OtherJudged, ThemeReader};
use crate::person_files::{self, Files, Which};
use crate::whose::Whose;
use crate::{guide, options::Takes};

/// The most parts one proposal has. **Provisional**: more than a person weighs at once.
const MOST_PARTS: usize = 20;

/// The most lines a person may say yes to; a longer one is applied by hand, where it is shown a
/// page at a time.
pub const MOST_LINES: usize = 40;

/// How much of a line a screen shows on one row, in characters. **Provisional.**
const ROW: usize = 100;

/// The longest reason, in characters: one line. **Provisional.**
const MOST_OF_A_REASON: usize = 300;

/// A change, as an agent writes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposed {
    /// Each setting, and what it would be.
    #[serde(default)]
    pub changes: Vec<Part>,
    /// Each deployment, model or way to sign in, made or taken away whole.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<Entry>,
    /// Another file of the person's, made, replaced or taken away whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<OtherFile>,
    /// Why, in a line, which its person is shown as the agent's words.
    #[serde(default)]
    pub why: String,
    /// How far it reaches.
    #[serde(default)]
    pub reach: Reach,
}

/// How far a change reaches, as it is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// This session, and no file.
    Session,
    /// Every session from now on.
    #[default]
    FromNowOn,
}

impl From<Reach> for SettingReach {
    fn from(reach: Reach) -> Self {
        match reach {
            Reach::Session => Self::Session,
            Reach::FromNowOn => Self::FromNowOn,
        }
    }
}

/// One setting and what it would be: exactly one of the four.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    /// Its key, as the table has it.
    pub key: String,
    /// The deployment, model or binding it is of, where there are several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
    /// Set to this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<serde_json::Value>,
    /// Set by nothing any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unset: bool,
    /// This put into its list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add: Option<serde_json::Value>,
    /// This taken out of its list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove: Option<serde_json::Value>,
}

/// What an entry is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A server that is asked for a model.
    Deployment,
    /// A model, whoever serves it.
    Model,
    /// A way to sign in: where a key is kept, and never the key.
    Credential,
}

impl EntryKind {
    /// Its file, the table there, and how its settings' keys begin.
    const fn place(self) -> (FileKind, Which, &'static str, &'static str) {
        match self {
            Self::Deployment => (FileKind::Models, Which::Models, "deployments", "deployment"),
            Self::Model => (FileKind::Models, Which::Models, "models", "model"),
            Self::Credential => (
                FileKind::Credentials,
                Which::Credentials,
                "credentials",
                "credential",
            ),
        }
    }
}

impl EntryKind {
    /// The settings one has, as its file's reader has them.
    fn keys(self) -> Vec<&'static str> {
        match self {
            Self::Deployment => oath_inference::configuration::DEPLOYMENT_KEYS.to_vec(),
            Self::Model => oath_inference::configuration::MODEL_KEYS.to_vec(),
            Self::Credential => oath_extensions::credentials::BINDING_KEYS
                .iter()
                .map(|(key, _)| *key)
                .collect(),
        }
    }
}

/// A deployment, a model or a way to sign in, made or taken away whole.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Which of them.
    pub kind: EntryKind,
    /// Its name.
    pub name: String,
    /// Its settings, each by the end of its key; none to take it away.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with: Option<serde_json::Map<String, serde_json::Value>>,
}

/// What a proposal's kinds are, said to an agent that wrote one otherwise.
const HOW: &str = "a proposal is `{\"changes\": [{\"key\": \"turn.max_cost\", \"to\": 5}], \"why\": \
                   \"...\"}`: each change one of `to`, `unset`: true, `add` or `remove`, with `of` \
                   naming the deployment, model or binding where there are several, and `reach`: \
                   \"session\" for this session alone. The guide's page `proposals` has every form";

impl Proposed {
    /// `value` as one.
    ///
    /// # Errors
    ///
    /// How it should be.
    pub fn read(value: &serde_json::Value) -> Result<Self, String> {
        serde_json::from_value(value.clone()).map_err(|e| format!("{e}; {HOW}"))
    }

    /// Whether it is written as one is.
    ///
    /// # Errors
    ///
    /// How it should be.
    pub fn check(&self) -> Result<(), String> {
        let parts = self.changes.len() + self.entries.len() + usize::from(self.file.is_some());
        if parts == 0 || parts > MOST_PARTS {
            return Err(format!("1 to {MOST_PARTS} changes at once; {HOW}"));
        }
        for part in &self.changes {
            let ways = usize::from(part.to.is_some())
                + usize::from(part.unset)
                + usize::from(part.add.is_some())
                + usize::from(part.remove.is_some());
            if ways != 1 {
                return Err(format!("`{}` says {ways} of the four; {HOW}", part.key));
            }
        }
        Ok(())
    }

    /// The reason, on one line, with nothing hidden in it.
    #[must_use]
    pub fn reason(&self) -> String {
        let line: String = (self.why.split_whitespace().collect::<Vec<_>>().join(" "))
            .chars()
            .take(MOST_OF_A_REASON)
            .collect();
        let shown = oath_core::text::reveal(&line).into_owned();
        oath_core::secret::redact(&shown).into_owned()
    }
}

/// The person's files as `layers` has them, to be changed: `dir` is where they are, and `system`
/// the machine's directory, which a file is judged over.
///
/// # Errors
///
/// Why one of them cannot be changed as it is.
pub fn files_of(layers: &Layers, dir: PathBuf, system: Option<PathBuf>) -> Result<Files, String> {
    let file =
        |name: &str, text: &Option<String>| person_files::File::of(dir.join(name), text.clone());
    Ok(Files {
        models: file(crate::models::MODELS_FILE, &layers.person.models)?,
        credentials: file(
            crate::first_run::CREDENTIALS_FILE,
            &layers.person.credentials,
        )?,
        config: file(crate::first_run::CONFIG_FILE, &layers.person.config),
        others: Vec::new(),
        dir,
        system,
    })
}

/// `layers` with the person's files as `files` would have them.
#[must_use]
pub fn with_files(layers: &Layers, files: &Files) -> Layers {
    let text = |which: Which, was: &Option<String>| match files.file(which) {
        Ok(file) if file.changed() => Some(file.text()),
        _ => was.clone(),
    };
    Layers {
        person: Texts {
            config: text(Which::Config, &layers.person.config),
            models: text(Which::Models, &layers.person.models),
            credentials: text(Which::Credentials, &layers.person.credentials),
        },
        ..layers.clone()
    }
}

/// Put what `proposed` says into `files`, which say what `layers` has: all of it, or none.
///
/// # Errors
///
/// Why one cannot be, in words for the agent that wrote it.
pub fn put_into(
    files: &mut Files,
    layers: &Layers,
    proposed: &Proposed,
    themes: Option<ThemeReader>,
) -> Result<(), String> {
    let mut made = files.clone();
    if let Some(file) = &proposed.file {
        made.others
            .push(crate::other_files::written(file, &made.dir, themes)?);
    }
    // What one is of may be made by the same proposal.
    for entry in &proposed.entries {
        let now = with_files(layers, &made);
        put_entry(&mut made, &now, entry)?;
    }
    for part in &proposed.changes {
        let now = with_files(layers, &made);
        put_one(&mut made, &now, part, themes)?;
    }
    for which in [Which::Credentials, Which::Models, Which::Config] {
        if let Some(why) = made.refusal(which) {
            return Err(format!("oath would not read the file so: {why}"));
        }
    }
    if let Some(why) = made.curator_refusal() {
        return Err(why);
    }
    *files = made;
    Ok(())
}

fn put_one(
    files: &mut Files,
    now: &Layers,
    part: &Part,
    themes: Option<ThemeReader>,
) -> Result<(), String> {
    let setting = options::named(&part.key).ok_or_else(|| no_such(&part.key))?;
    if part.key == "grants.default"
        && let Some((item, puts_in)) = (part.add.as_ref().map(|item| (item, true)))
            .or_else(|| part.remove.as_ref().map(|item| (item, false)))
    {
        return put_grant(files, now, item, puts_in);
    }
    let (which, path) = place(setting, part.of.as_deref(), now)?;
    let value = if part.unset {
        None
    } else if let Some(to) = &part.to {
        // A theme that is proposed beside it is there once it is applied.
        let names = themes
            .filter(|_| matches!(setting.takes, Takes::Theme))
            .map(|themes| {
                let made = (files.others.iter())
                    .filter_map(|one| one.name.strip_prefix("themes/")?.strip_suffix(".toml"))
                    .map(str::to_owned);
                (themes.names)().into_iter().chain(made).collect::<Vec<_>>()
            });
        Some(item_of(setting, to, names.as_deref())?)
    } else {
        let (item, puts_in) = match (&part.add, &part.remove) {
            (Some(item), _) => (item, true),
            (_, Some(item)) => (item, false),
            _ => return Err(HOW.to_owned()),
        };
        Some(with_item(setting, now, part, item, puts_in)?)
    };
    let file = files.file_mut(which)?;
    person_files::put(file.doc.as_table_mut(), &path, value);
    Ok(())
}

/// Make `entry` or take it away.
fn put_entry(files: &mut Files, now: &Layers, entry: &Entry) -> Result<(), String> {
    let (kind, which, section, of) = entry.kind.place();
    let name = oath_core::text::reveal(&entry.name).into_owned();
    let there = now.entries(kind, section);
    let Some(with) = &entry.with else {
        return match there.get(&entry.name) {
            None => Err(format!("there is no {of} `{name}`")),
            Some((_, By::System)) => Err(format!(
                "the {of} `{name}` is set for this machine, in /etc/oath, which oath may not write"
            )),
            Some(_) => {
                let file = files.file_mut(which)?;
                let at = [section.to_owned(), entry.name.clone()];
                person_files::put(file.doc.as_table_mut(), &at, None);
                Ok(())
            }
        };
    };
    if !crate::first_run::valid_binding_name(&entry.name) {
        return Err(format!(
            "`{name}` is no name for one: lowercase letters, digits and single hyphens"
        ));
    }
    if there.contains_key(&entry.name) {
        return Err(format!(
            "there is a {of} `{name}` already: change it by its settings, `{of}.…` with `of`, or \
             give yours a name of its own"
        ));
    }
    let mut table = toml_edit::Table::new();
    table.decor_mut().set_prefix("\n");
    for (key, value) in with {
        let keys = entry.kind.keys();
        if !keys.contains(&key.as_str()) {
            return Err(format!(
                "a {of} has no `{}`; it has {}",
                oath_core::text::reveal(key),
                named(
                    keys.iter()
                        .map(|key| (*key).to_owned())
                        .collect::<Vec<_>>()
                        .iter()
                )
            ));
        }
        let made = toml::Value::try_from(value)
            .map_err(|_| format!("`{key}` holds nothing a file may"))?;
        table.insert(key, item(&made)?);
    }
    let file = files.file_mut(which)?;
    person_files::set_entry(file, section, &entry.name, table, &[]);
    Ok(())
}

/// Have a session be granted `item`, or not: in the list its person wrote where they wrote one, and
/// else beside the one there is, so that what the machine's file or a later build puts in that is kept.
fn put_grant(
    files: &mut Files,
    now: &Layers,
    item: &serde_json::Value,
    puts_in: bool,
) -> Result<(), String> {
    let item = item
        .as_str()
        .ok_or_else(|| "`grants.default` holds the names of capabilities".to_owned())?;
    if let Some(Takes::SomeOf(every)) = options::named("grants.default").map(|row| row.takes)
        && !every().iter().any(|one| one == item)
    {
        return Err(format!(
            "there is no capability `{}`; there are {}",
            oath_core::text::reveal(item),
            named(every().iter())
        ));
    }
    if changing::granted(now).iter().any(|one| one == item) == puts_in {
        return Err(format!(
            "`grants.default` {} it already",
            if puts_in { "has" } else { "is without" }
        ));
    }
    let list = |key: &str| changing::words_of(now, key);
    let (default, by) = list("grants.default").unwrap_or_else(|| (Vec::new(), By::Default));
    let words = |key: &str| list(key).map_or_else(Vec::new, |(words, _)| words);
    let (also, without) = (words("grants.also"), words("grants.without"));
    let with =
        |of: &[String]| -> Vec<String> { of.iter().cloned().chain([item.to_owned()]).collect() };
    let less =
        |of: &[String]| -> Vec<String> { of.iter().filter(|one| *one != item).cloned().collect() };
    let named = |of: &[String]| of.iter().any(|one| one == item);
    let (theirs, in_default) = (by == By::Person, named(&default));
    let mut writes: Vec<(&str, Vec<String>)> = Vec::new();
    if puts_in {
        if named(&without) {
            writes.push(("without", less(&without)));
        }
        match (in_default || named(&also), theirs) {
            (true, _) => {}
            (false, true) => writes.push(("default", with(&default))),
            (false, false) => writes.push(("also", with(&also))),
        }
    } else {
        if named(&also) {
            writes.push(("also", less(&also)));
        }
        match (in_default, theirs) {
            (false, _) => {}
            (true, true) => writes.push(("default", less(&default))),
            (true, false) => writes.push(("without", with(&without))),
        }
    }
    let file = files.file_mut(Which::Config)?;
    for (key, words) in writes {
        // An empty list of these says nothing, and an empty `default` that there are none.
        let value = if words.is_empty() && key != "default" {
            None
        } else {
            let words = words.into_iter().map(toml::Value::String).collect();
            Some(self::item(&toml::Value::Array(words))?)
        };
        let at = ["grants".to_owned(), key.to_owned()];
        person_files::put(file.doc.as_table_mut(), &at, value);
    }
    Ok(())
}

/// What stands for a key there is none of: the nearest there are.
fn no_such(key: &str) -> String {
    let rows: Vec<&Offered> = options::GROUPS
        .iter()
        .flat_map(|group| group.settings)
        .collect();
    let texts: Vec<Vec<String>> = rows
        .iter()
        .map(|row| guide::words(&format!("{} {}", row.key, row.about)))
        .collect();
    let mut near: Vec<(f64, &str)> = guide::how_said(&key.replace('.', " "), &texts)
        .into_iter()
        .zip(rows.iter().map(|row| row.key))
        .filter(|(score, _)| *score > 0.0)
        .collect();
    near.sort_by(|(a, _), (b, _)| b.total_cmp(a));
    // One slip of the hand is nearer than any word of it.
    if let Some(slip) = rows
        .iter()
        .map(|row| row.key)
        .min_by_key(|one| apart(key, one))
        && apart(key, slip) <= 3
    {
        near.retain(|(_, one)| *one != slip);
        near.insert(0, (f64::MAX, slip));
    }
    let near: Vec<String> = near
        .iter()
        .take(4)
        .map(|(_, key)| format!("`{key}`"))
        .collect();
    let key = oath_core::text::reveal(key).into_owned();
    if near.is_empty() {
        format!("there is no setting `{key}`: `read` \"settings\" lists what there is")
    } else {
        format!("there is no setting `{key}`; there are {}", near.join(", "))
    }
}

/// How many letters are to be put in, taken out or changed to make `a` of `b`.
fn apart(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    // A key is short; what is longer is none.
    for (i, x) in a.chars().take(100).enumerate() {
        let mut before = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let changed = before + usize::from(x != *y);
            before = row[j + 1];
            row[j + 1] = changed.min(before + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

/// Where `setting` is: its file and its path there, `of` naming the entry of one that has several.
fn place(
    setting: &Offered,
    of: Option<&str>,
    now: &Layers,
) -> Result<(Which, Vec<String>), String> {
    let (place, key) = setting.place();
    let (kind, which, section) = match place {
        Place::Config => {
            return Ok((Which::Config, key.split('.').map(str::to_owned).collect()));
        }
        Place::Routing => return Ok((Which::Models, vec!["routing".to_owned(), key.to_owned()])),
        Place::Deployment => (FileKind::Models, Which::Models, "deployments"),
        Place::Model => (FileKind::Models, Which::Models, "models"),
        Place::Credential => (FileKind::Credentials, Which::Credentials, "credentials"),
    };
    let there = now.entries(kind, section);
    let name = match (of, there.len()) {
        (Some(of), _) => of.to_owned(),
        (None, 1) => there.keys().next().cloned().unwrap_or_default(),
        _ => {
            return Err(format!(
                "`{}` is of one of {}: name it by `of`",
                setting.key,
                named(there.keys())
            ));
        }
    };
    match there.get(&name) {
        None => Err(format!(
            "there is no `{}` among {}",
            oath_core::text::reveal(&name),
            named(there.keys())
        )),
        // The person's own file has none of it, and one of the same name there would take the
        // machine's away whole.
        Some((_, By::System)) => Err(format!(
            "`{name}` is set for this machine, in /etc/oath, which oath may not write: a \
             deployment or a model of your person's own takes a name of its own"
        )),
        Some(_) => Ok((which, vec![section.to_owned(), name, key.to_owned()])),
    }
}

fn named<'n>(names: impl Iterator<Item = &'n String>) -> String {
    let names: Vec<String> = names
        .map(|name| format!("`{}`", oath_core::text::reveal(name)))
        .collect();
    if names.is_empty() {
        "none there is".to_owned()
    } else {
        names.join(", ")
    }
}

/// `value` as a file holds one: as a person would type it, where it is a word of theirs.
fn item_of(
    setting: &Offered,
    value: &serde_json::Value,
    themes: Option<&[String]>,
) -> Result<Item, String> {
    let words = match value {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(n) if matches!(setting.takes, Takes::Dollars) => {
            Some(n.to_string())
        }
        serde_json::Value::Bool(yes) => Some(if *yes { "yes" } else { "no" }.to_owned()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    if let Some(words) = words {
        return person_files::read(setting, &words, themes)
            .map_err(|why| format!("`{}` {why}", setting.key));
    }
    let made = toml::Value::try_from(value)
        .map_err(|_| format!("`{}` holds nothing a file may", setting.key))?;
    item(&made)
}

/// What a file writes a value as, as an item of one.
///
/// # Errors
///
/// That it is none.
pub(crate) fn item_written(text: &str) -> Result<Item, String> {
    let read: toml::Table = toml::from_str(&format!("v = {text}\n"))
        .map_err(|_| "it is no value a file holds".to_owned())?;
    item(
        read.get("v")
            .ok_or_else(|| "it is no value a file holds".to_owned())?,
    )
}

/// `value` as an item of a file.
fn item(value: &toml::Value) -> Result<Item, String> {
    let mut table = toml::Table::new();
    table.insert("v".to_owned(), value.clone());
    // On one line, as setup writes one.
    let text = format!("v = {value}\n");
    let doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|_| "it is no value a file holds".to_owned())?;
    doc.as_table()
        .get("v")
        .cloned()
        .ok_or_else(|| "it is no value a file holds".to_owned())
}

/// The list of `setting` with `item` put in or taken out, as it would be written.
fn with_item(
    setting: &Offered,
    now: &Layers,
    part: &Part,
    item_: &serde_json::Value,
    puts_in: bool,
) -> Result<Item, String> {
    if !matches!(setting.takes, Takes::List | Takes::SomeOf(_)) {
        return Err(format!(
            "`{}` is no list: say what it would be with `to`",
            setting.key
        ));
    }
    let held = now
        .values(setting)
        .into_iter()
        .find(|value| part.of.is_none() || value.of == part.of)
        .and_then(|value| value.value.as_array().cloned())
        .unwrap_or_default();
    let one = toml::Value::try_from(item_)
        .map_err(|_| format!("`{}` holds nothing of that kind", setting.key))?;
    let there = held.contains(&one);
    if there == puts_in {
        return Err(format!(
            "`{}` {} it already",
            setting.key,
            if puts_in { "has" } else { "is without" }
        ));
    }
    let list: Vec<toml::Value> = if puts_in {
        held.into_iter().chain([one]).collect()
    } else {
        held.into_iter().filter(|held| *held != one).collect()
    };
    item(&toml::Value::Array(list))
}

/// What a person is shown of a proposal, line by line, in the host's words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shown {
    /// The lines, the agent's reason apart from them.
    pub lines: Vec<String>,
    /// The words in a file it would write, which are the agent's too, a line each.
    #[serde(default)]
    pub words: Vec<String>,
    /// The agent's reason, for a client to show as its own words.
    pub reason: String,
    /// What others wrote that its session had read as it proposed this, a line each.
    #[serde(default)]
    pub beside: Vec<String>,
    /// What applying it takes.
    pub needs: SettingNeeds,
    /// The setting, or the file, whose name its person types to apply it, in place of a letter; none
    /// where a letter does.
    #[serde(default)]
    pub typed: Option<String>,
}

impl Shown {
    /// The same, with what others wrote that its session had read.
    #[must_use]
    pub fn beside(self, beside: Vec<String>) -> Self {
        Self { beside, ..self }
    }

    /// The digest of all of it, which a yes names.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let whole = serde_json::to_vec(self).unwrap_or_default();
        oath_store::artifact::content_digest(&whole)
    }
}

/// `judged` and `others` as their person is shown them, as proposal `number` reaching `reach`. `by_hand` says why
/// it could only be applied so though its settings let a yes do it: a file that may not be written.
#[must_use]
pub fn shown(
    judged: &Judged,
    others: &[OtherJudged],
    number: u32,
    reach: SettingReach,
    reason: String,
    by_hand: Option<&str>,
) -> Shown {
    let mut lines = vec![match reach {
        SettingReach::Session => format!("Proposal {number}, for this session alone:"),
        SettingReach::FromNowOn => format!("Proposal {number}, for every session from now on:"),
    }];
    lines.extend(changes_said(judged, false));
    lines.extend(others.iter().flat_map(|one| one.lines.clone()));
    lines.extend(consequences(judged, false));
    lines.extend((others.iter().flat_map(|one| &one.notes)).map(|note| format!("  Note: {note}.")));
    let words: Vec<String> = others.iter().flat_map(|one| one.words.clone()).collect();
    let whose = (others.iter()).fold(judged.whose, |whose, one| whose.or(one.whose));
    let why = match whose {
        Whose::Hand(why) => Some(why),
        _ => by_hand,
    };
    let costs: std::collections::BTreeSet<&str> = judged
        .changes
        .iter()
        .filter_map(|one| match one.whose {
            Whose::Said(cost) => Some(cost),
            _ => None,
        })
        .collect();
    lines.extend(
        costs
            .into_iter()
            .map(|cost| format!("  What it costs you: {cost}.")),
    );
    // As many as they take on a screen, since one line may hold a thousand things.
    let rows: usize = (lines.iter().chain(&words))
        .map(|line| line.chars().count().div_ceil(ROW).max(1))
        .sum();
    let long = rows + 1 > MOST_LINES;
    let needs = if why.is_some() || long {
        SettingNeeds::Hand
    } else {
        SettingNeeds::Yes
    };
    lines.push(match (why, needs) {
        (Some(why), _) => {
            format!("Only you can apply it, since {why}: `oath proposal apply {number}`.")
        }
        (None, SettingNeeds::Hand) => {
            format!("It is long, so it is yours to read and apply: `oath proposal apply {number}`.")
        }
        (None, SettingNeeds::Yes) => {
            "It is applied on your yes, and `oath proposal undo` puts it back.".to_owned()
        }
    });
    Shown {
        lines,
        words,
        reason,
        beside: Vec::new(),
        needs,
        // What comes whole is applied by its own name, and else by the setting's.
        typed: (judged.changes.iter())
            .find(|one| one.is_typed())
            .map(|one| {
                (judged.entries.iter().find(|entry| entry.has(one)))
                    .map_or_else(|| one.key.clone(), |entry| entry.name.clone())
            })
            .or_else(|| {
                let one = others.iter().find(|one| one.typed)?;
                Some(one.name.clone())
            }),
    }
}

/// What a proposal is of, by its settings' keys, and by its kind and name for what comes or goes whole.
#[must_use]
pub fn keys_of(judged: &Judged, others: &[OtherJudged]) -> Vec<String> {
    let whole = |one: &Changed| judged.entries.iter().any(|entry| entry.has(one));
    let keys: std::collections::BTreeSet<String> = (judged.changes.iter())
        .filter(|one| !whole(one))
        .map(|one| one.key.clone())
        .chain((judged.entries.iter()).map(|entry| format!("{} {}", entry.kind, entry.name)))
        .chain(others.iter().map(|one| one.name.clone()))
        .collect();
    keys.into_iter().collect()
}

/// Every change of `judged`, a line each: what comes or goes whole by its name first and its settings
/// beneath it.
#[must_use]
pub fn changes_said(judged: &Judged, to_agent: bool) -> Vec<String> {
    let mut lines = Vec::new();
    for entry in &judged.entries {
        let name = oath_core::text::reveal(&entry.name);
        lines.push(if entry.comes {
            format!("  A new {}, `{name}`:", entry.what())
        } else {
            format!("  Taken away, the {} `{name}`, which is:", entry.what())
        });
        for (key, one) in (judged.changes.iter()).filter_map(|one| Some((entry.own(one)?, one))) {
            let value = if entry.comes { &one.would } else { &one.now };
            lines.push(format!(
                "    `{key}`: {}",
                one.shown(value.as_ref(), to_agent)
            ));
        }
    }
    let whole = |one: &Changed| judged.entries.iter().any(|entry| entry.has(one));
    lines.extend(
        (judged.changes.iter())
            .filter(|one| !whole(one))
            .map(|one| said(one, to_agent)),
    );
    lines
}

/// What a change of one setting is, on a line: whole to its person, and to an agent as the setting
/// may be shown.
#[must_use]
pub fn said(one: &Changed, to_agent: bool) -> String {
    let of = one
        .of
        .as_ref()
        .map(|of| format!(" for `{}`", oath_core::text::reveal(of)))
        .unwrap_or_default();
    let key = oath_core::text::reveal(&one.key);
    // Of a list, what is put in and what is taken out: a person compares two long ones badly.
    let items = |value: &Option<toml::Value>| value.as_ref().and_then(|v| v.as_array().cloned());
    let apart = match (items(&one.now), items(&one.would)) {
        (Some(now), Some(would)) if now.len() + would.len() > 4 && !one.is_kept_back(to_agent) => {
            let only = |of: &[toml::Value], not: &[toml::Value]| {
                let only: Vec<toml::Value> = of
                    .iter()
                    .filter(|one| !not.contains(one))
                    .cloned()
                    .collect();
                (!only.is_empty()).then(|| one.shown(Some(&toml::Value::Array(only)), to_agent))
            };
            let (new, gone) = (only(&would, &now), only(&now, &would));
            let said: Vec<String> = [("with", new), ("without", gone)]
                .into_iter()
                .filter_map(|(word, of)| Some(format!("{word} {}", of?)))
                .collect();
            (!said.is_empty()).then(|| format!("{}; {} in all", said.join("; "), would.len()))
        }
        _ => None,
    };
    let mut line = match apart {
        Some(apart) => format!("  `{key}`{of}: {apart}"),
        None => format!(
            "  `{key}`{of}: {} -> {}",
            one.shown(one.now.as_ref(), to_agent),
            one.shown(one.would.as_ref(), to_agent)
        ),
    };
    if one.held != one.now && one.setting.is_some() {
        let _ = write!(
            line,
            " (oath goes by {} until the file is taken up)",
            one.shown(one.held.as_ref(), to_agent)
        );
    }
    line
}

/// What a change would do beside its own lines: whole to its person, and to an agent without the names
/// of the machines a key is sent to, which may be on their own network.
#[must_use]
pub fn consequences(judged: &Judged, to_agent: bool) -> Vec<String> {
    let mut lines = Vec::new();
    for one in &judged.loses {
        lines.push(format!(
            "  `{}` was set for this machine by its administrator, and would no longer hold.",
            one.key
        ));
    }
    for moved in &judged.moves {
        let work = if moved.later {
            format!(
                "Once what else waits in your files is taken up, {}",
                lower(work_in_words(moved.work))
            )
        } else {
            work_in_words(moved.work).to_owned()
        };
        lines.push(match (&moved.from, &moved.to) {
            (Some(from), Some(to)) => {
                format!("  {work} would go to `{to}` instead of `{from}`.")
            }
            (None, Some(to)) => format!("  {work} would go to `{to}`; nobody does it now."),
            (Some(from), None) => {
                format!("  {work}, which `{from}` does now, would be done by nobody.")
            }
            (None, None) => continue,
        });
    }
    if to_agent && !judged.keys.is_empty() {
        lines.push("  A key of theirs would be sent somewhere it is not sent now.".to_owned());
    } else {
        lines.extend(judged.keys.iter().map(|key| format!("  {}.", capital(key))));
    }
    lines.extend(judged.not.iter().map(|not| format!("  Note: {not}.")));
    lines.extend((judged.unchecked.iter()).map(|what| format!("  Not checked: {what}.")));
    if !judged.waits.is_empty() {
        let waits: Vec<String> = judged.waits.iter().map(|key| format!("`{key}`")).collect();
        lines.push(format!(
            "  Your files also say something new of {}, which is no part of this and stays as it \
             is.",
            waits.join(", ")
        ));
    }
    lines
}

fn lower(text: &str) -> String {
    let mut letters = text.chars();
    letters
        .next()
        .map(|first| first.to_lowercase().chain(letters).collect())
        .unwrap_or_default()
}

fn capital(text: &str) -> String {
    let mut letters = text.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
}

/// A kind of work, as its person knows it.
const fn work_in_words(work: WorkloadClass) -> &'static str {
    match work {
        WorkloadClass::AgentForeground => "Your conversation",
        WorkloadClass::AgentSubtask => "Its workers' tasks",
        WorkloadClass::Verification => "Checking a worker's changes",
        WorkloadClass::MemoryExtraction => {
            "Finding what to remember, which reads your conversations"
        }
        WorkloadClass::MemoryConsolidation => "Tidying what is remembered, which reads it",
        WorkloadClass::ContextCompaction => "Summing up a long conversation",
        WorkloadClass::RetrievalRerank => "Choosing what to recall",
        WorkloadClass::VisionAnalysis => "Looking at pictures",
        WorkloadClass::TitleGeneration => "Naming a session",
        WorkloadClass::Classification => "Sorting",
        WorkloadClass::Embedding => "Searching memory by meaning",
        WorkloadClass::Transcription => "Writing down recordings",
        WorkloadClass::WebSearch => "Searching the web",
        _ => "Other work",
    }
}

/// Whether oath may write `path` on a yes, or why its person must: a target that is read-only, or
/// lies where an agent works.
///
/// # Errors
///
/// Why not, in words that follow *since*.
pub fn may_write(path: &Path, agents_folders: &[PathBuf]) -> Result<(), &'static str> {
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    if agents_folders.iter().any(|folder| {
        let folder = std::fs::canonicalize(folder).unwrap_or_else(|_| folder.clone());
        target.starts_with(folder)
    }) {
        return Err("its file lies in a folder your agents work in");
    }
    // What a link leads to in a store of packages is written by nobody; anything else that refuses
    // says so as it is written.
    let kept = |path: &Path| std::fs::metadata(path).is_ok_and(|at| at.permissions().readonly());
    if kept(&target) || target.parent().is_some_and(kept) {
        return Err("its file may not be written");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changing::judge_plain;

    const DIR: &str = "/home/x/.config/oath";

    fn person(config: &str, models: &str) -> Layers {
        let text = |text: &str| (!text.is_empty()).then(|| format!("schema_version = 1\n{text}"));
        Layers {
            person: Texts {
                config: text(config),
                models: text(models),
                credentials: None,
            },
            ..Layers::default()
        }
    }

    fn proposed(changes: serde_json::Value) -> Proposed {
        serde_json::from_value(serde_json::json!({ "changes": changes, "why": "a reason" }))
            .unwrap()
    }

    /// What `changes` of `now` come to, as text and as a person is shown it.
    fn made(now: &Layers, changes: serde_json::Value) -> Result<(Files, Shown), String> {
        let proposed = proposed(changes);
        proposed.check()?;
        let mut files = files_of(now, DIR.into(), None)?;
        put_into(&mut files, now, &proposed, None)?;
        let would = with_files(now, &files);
        let judged = judge_plain(now, now, &would, &|_| Ok(Vec::new()), None);
        let shown = shown(
            &judged,
            &[],
            3,
            SettingReach::FromNowOn,
            proposed.reason(),
            None,
        );
        Ok((files, shown))
    }

    const MODELS: &str = "[models.m]\nfamily = \"m\"\nversion = \"1\"\ncontext_limit = 128000\n\
                          output_limit = 8192\n[deployments.d]\nprovider = \"openai_compatible\"\n\
                          model = \"m\"\nprovider_model = \"m\"\nendpoint = \"http://127.0.0.1:1/v1\"\n";

    // A change is written where it belongs and nothing else of the file is touched, its comments
    // among them; and its person is shown what would be what, and what applying it takes.
    #[test]
    fn a_change_is_written_in_its_place_and_said_in_the_hosts_words() {
        let now = person(
            "# mine\n[turn]\nmax_cost = 5.0 # enough\n[shell]\ntheme = \"nord\"\n",
            MODELS,
        );
        let (files, shown) = made(
            &now,
            serde_json::json!([
                { "key": "turn.max_cost", "to": 2.5 },
                { "key": "shell.theme", "unset": true },
                { "key": "notify.bell", "to": true },
            ]),
        )
        .unwrap();
        let text = files.config.as_ref().unwrap().text();
        assert!(
            text.contains("# mine\n[turn]\nmax_cost = 2.5 # enough\n"),
            "{text}"
        );
        assert!(
            !text.contains("theme") && text.contains("bell = true"),
            "{text}"
        );
        assert!(!files.models.changed());
        assert_eq!(shown.needs, SettingNeeds::Yes, "{shown:?}");
        assert_eq!(shown.lines[0], "Proposal 3, for every session from now on:");
        for line in [
            "  `turn.max_cost`: 5.0 -> 2.5",
            "  `shell.theme`: nord -> default",
            "  `notify.bell`: no -> yes",
        ] {
            assert!(
                shown.lines.iter().any(|one| one == line),
                "{line}: {shown:#?}"
            );
        }
        assert!(
            shown
                .lines
                .iter()
                .any(|line| line.contains("none of your deployments has a price")),
            "{shown:#?}"
        );
        assert_eq!(shown.reason, "a reason");
    }

    // One part that is its person's own to make makes all of it so, and says why.
    #[test]
    fn a_proposal_is_as_its_loosest_part_is() {
        let now = person("[turn]\nmax_cost = 5.0\n", MODELS);
        let (_, shown) = made(
            &now,
            serde_json::json!([
                { "key": "shell.theme", "to": "nord" },
                { "key": "turn.max_cost", "to": 9 },
            ]),
        )
        .unwrap();
        assert_eq!(shown.needs, SettingNeeds::Hand);
        assert!(
            shown
                .lines
                .last()
                .unwrap()
                .ends_with("`oath proposal apply 3`."),
            "{shown:#?}"
        );
    }

    // What a yes is to is all of what was shown: another reason is another digest.
    #[test]
    fn a_yes_is_to_what_was_shown_and_nothing_else() {
        let now = person("", MODELS);
        let one = |to: &str| {
            made(
                &now,
                serde_json::json!([{ "key": "shell.theme", "to": to }]),
            )
            .unwrap()
            .1
        };
        let (nord, light) = (one("nord"), one("light"));
        assert_ne!(nord.digest(), light.digest());
        let mut said = nord.clone();
        said.reason = "another".to_owned();
        assert_ne!(nord.digest(), said.digest());
        assert_eq!(nord.digest(), one("nord").digest());
    }

    // A list has one put in or taken out, and is refused what it has or has not already.
    #[test]
    fn one_item_goes_into_a_list_or_out_of_it() {
        let now = person("[undo]\nexclude = [\"a\", \"b\"]\n", MODELS);
        let text = |part: serde_json::Value| {
            made(&now, serde_json::json!([part])).map(|(files, _)| files.config.unwrap().text())
        };
        let of = |way: &str, item: &str| serde_json::json!({ "key": "undo.exclude", way: item });
        assert!(
            text(of("remove", "a"))
                .unwrap()
                .contains("exclude = [\"b\"]")
        );
        assert!(
            text(of("add", "c"))
                .unwrap()
                .contains("exclude = [\"a\", \"b\", \"c\"]")
        );
        assert!(text(of("add", "a")).unwrap_err().contains("has it already"));
        assert!(
            text(of("remove", "z"))
                .unwrap_err()
                .contains("is without it already")
        );
    }

    // Every proposal the guide's page writes out is one, and would be written.
    #[test]
    fn what_the_guide_writes_out_is_a_proposal() {
        let page = include_str!("../../../guide/proposals.md");
        let blocks: Vec<&str> = (page.split("```json").skip(1))
            .map(|rest| rest.split("```").next().unwrap())
            .collect();
        assert_eq!(blocks.len(), 3);
        for block in blocks {
            let whole: serde_json::Value = serde_json::from_str(block).unwrap();
            let proposed = Proposed::read(whole.get("propose").unwrap_or(&whole)).unwrap();
            proposed.check().unwrap();
            let now = person("", MODELS);
            let mut files = files_of(&now, "/nowhere".into(), None).unwrap();
            put_into(&mut files, &now, &proposed, None)
                .unwrap_or_else(|why| panic!("{block}: {why}"));
            assert!(files.any_changed(), "{block}");
        }
    }

    // A server is proposed whole, with its model: it is shown by its name with each of its settings
    // beneath, is its person's own to make, and what it names nobody looked at. A key is no part of one.
    #[test]
    fn a_server_and_its_model_are_proposed_whole() {
        let now = person("", MODELS);
        let of = |entries: serde_json::Value| {
            let proposed = Proposed::read(&serde_json::json!({ "entries": entries }))?;
            proposed.check()?;
            let mut files = files_of(&now, DIR.into(), None)?;
            put_into(&mut files, &now, &proposed, None)?;
            let would = with_files(&now, &files);
            let judged = judge_plain(&now, &now, &would, &|_| Ok(Vec::new()), None);
            let shown = shown(
                &judged,
                &[],
                3,
                SettingReach::FromNowOn,
                String::new(),
                None,
            );
            Ok::<_, String>((files, shown, keys_of(&judged, &[])))
        };
        let model = serde_json::json!({ "kind": "model", "name": "qwen", "with": {
            "family": "qwen", "version": "3", "context_limit": 32000, "output_limit": 4096,
            "tools": true } });
        let server = |with: serde_json::Value| {
            let mut whole = serde_json::json!({
                "model": "qwen", "provider": "openai_compatible", "provider_model": "qwen3",
                "endpoint": "http://127.0.0.1:11434/v1/chat/completions" });
            whole
                .as_object_mut()
                .unwrap()
                .extend(with.as_object().unwrap().clone());
            serde_json::json!({ "kind": "deployment", "name": "ollama", "with": whole })
        };
        let (files, shown, keys) =
            of(serde_json::json!([server(serde_json::json!({})), model])).unwrap();
        assert!(files.models.text().contains("[deployments.ollama]"));
        assert_eq!(keys, ["deployment ollama", "model qwen"]);
        assert_eq!(
            (shown.needs, shown.typed.is_some()),
            (SettingNeeds::Hand, true)
        );
        for line in [
            "  A new deployment, `ollama`:",
            "    `endpoint`: http://127.0.0.1:11434/v1/chat/completions",
            "  A new model, `qwen`:",
            "    `context_limit`: 32,000",
            "  Not checked: whether a server answers at what `deployments.ollama.endpoint` names.",
        ] {
            assert!(
                shown.lines.iter().any(|one| one == line),
                "{line}: {shown:#?}"
            );
        }
        // What is there is changed by its settings, what is not is named, a key it has not is told,
        // and what the host would not read is refused in its words.
        for (entries, why) in [
            (serde_json::json!([server(serde_json::json!({}))]), "qwen"),
            (
                serde_json::json!([server(serde_json::json!({ "key": "k" })), model]),
                "has no `key`",
            ),
            (
                serde_json::json!([{ "kind": "model", "name": "m", "with": {} }]),
                "already",
            ),
            (
                serde_json::json!([{ "kind": "model", "name": "n" }]),
                "there is no model `n`",
            ),
            (
                serde_json::json!([{ "kind": "model", "name": "../n", "with": {} }]),
                "is no name",
            ),
        ] {
            let said = of(entries.clone()).unwrap_err();
            assert!(said.contains(why), "{entries}: {said}");
        }
        let (_, shown, _) = of(serde_json::json!([
            { "kind": "deployment", "name": "d" }, { "kind": "model", "name": "m" }
        ]))
        .unwrap();
        assert!(
            shown
                .lines
                .iter()
                .any(|l| l == "  Taken away, the deployment `d`, which is:"),
            "{shown:#?}"
        );
    }

    // A capability given or taken where nobody set the list leaves the list each build has: what is
    // written is the one more, or the one fewer. In a list its person wrote it is put or taken out.
    #[test]
    fn a_grant_is_given_or_taken_without_writing_down_the_rest() {
        let text = |config: &str, way: &str, item: &str| {
            let part = serde_json::json!({ "key": "grants.default", way: item });
            made(&person(config, MODELS), serde_json::json!([part])).map(|(files, shown)| {
                let text = files.config.unwrap().text();
                (text.replace("schema_version = 1\n", ""), shown.needs)
            })
        };
        for (config, way, item, comes, needs) in [
            (
                "",
                "remove",
                "process.exec",
                "[grants]\nwithout = [\"process.exec\"]",
                SettingNeeds::Yes,
            ),
            (
                "",
                "add",
                "web.search",
                "[grants]\nalso = [\"web.search\"]",
                SettingNeeds::Hand,
            ),
            (
                "[grants]\nwithout = [\"process.exec\"]\n",
                "add",
                "process.exec",
                "[grants]",
                SettingNeeds::Hand,
            ),
            (
                "[grants]\nalso = [\"web.search\"]\n",
                "remove",
                "web.search",
                "[grants]",
                SettingNeeds::Yes,
            ),
            (
                "[grants]\ndefault = [\"process.exec\"]\n",
                "add",
                "filesystem.read",
                "[grants]\ndefault = [\"process.exec\", \"filesystem.read\"]",
                SettingNeeds::Hand,
            ),
            (
                "[grants]\ndefault = [\"process.exec\"]\n",
                "remove",
                "process.exec",
                "[grants]\ndefault = []",
                SettingNeeds::Yes,
            ),
        ] {
            let (text, whose) = text(config, way, item).unwrap();
            assert_eq!(
                (text.trim(), whose),
                (comes, needs),
                "{config} {way} {item}"
            );
        }
        assert!(
            text("", "add", "network.fly")
                .unwrap_err()
                .contains("no capability")
        );
        for (way, item) in [("add", "process.exec"), ("remove", "web.search")] {
            assert!(text("", way, item).unwrap_err().contains("already"));
        }
    }

    // One that is not right is answered with how it should be.
    #[test]
    fn one_that_is_not_right_is_answered_with_how_it_should_be() {
        let now = person("", MODELS);
        let why = |part: serde_json::Value| made(&now, serde_json::json!([part])).unwrap_err();
        for (part, said) in [
            (
                serde_json::json!({ "key": "turn.max_cos", "to": 1 }),
                "`turn.max_cost`",
            ),
            (
                serde_json::json!({ "key": "turn.max_cost" }),
                "says 0 of the four",
            ),
            (
                serde_json::json!({ "key": "turn.max_cost", "to": 1, "unset": true }),
                "says 2 of the four",
            ),
            (
                serde_json::json!({ "key": "turn.max_cost", "to": "lots" }),
                "turn.max_cost",
            ),
            (
                serde_json::json!({ "key": "turn.max_cost", "add": 1 }),
                "is no list",
            ),
            (
                serde_json::json!({ "key": "deployment.slots", "of": "e", "to": 2 }),
                "there is no `e` among `d`",
            ),
            (
                serde_json::json!({ "key": "undo.keep_days", "to": 0.5 }),
                "undo.keep_days",
            ),
        ] {
            let why = why(part.clone());
            assert!(why.contains(said), "{part}: {why}");
        }
        // The one there is need not be named.
        assert!(
            made(
                &now,
                serde_json::json!([{ "key": "deployment.slots", "to": 2 }])
            )
            .is_ok()
        );
    }

    // An agent's reason is one line of its own, with nothing hidden in it and no end to the host's.
    #[test]
    fn a_reason_is_one_line_with_nothing_hidden() {
        let reason = |why: &str| {
            Proposed {
                changes: Vec::new(),
                entries: Vec::new(),
                file: None,
                why: why.to_owned(),
                reach: Reach::default(),
            }
            .reason()
        };
        assert_eq!(
            reason("so\n\nIt is applied on your yes"),
            "so It is applied on your yes"
        );
        assert!(!reason("a\u{202e}b").contains('\u{202e}'));
        assert!(reason(&"x".repeat(5_000)).chars().count() <= MOST_OF_A_REASON);
    }
}

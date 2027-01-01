//! The person's configuration files, read, changed and written: `models.toml`,
//! `credentials.toml` and `config.toml` as `oath setup` changes them.
//!
//! [`Files`] holds the three as they would be written. [`read`] turns what a person
//! types into a value of a setting of [`crate::options`]' table, [`set`] puts it where
//! it belongs and has the host's own reader judge the whole, so that nothing the host
//! would refuse is found out later, and [`difference`] is what is shown before
//! [`write_whole`] writes. A comment, and whatever else of a file is not changed, stays
//! as it was written.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use oath_core::process::shell_words;
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::first_run::{self, CONFIG_FILE, CREDENTIALS_FILE, MODELS_FILE, ProviderKind};
use crate::options::{Offered, Place, Takes, grouped};
/// Which of the person's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// `models.toml`.
    Models,
    /// `credentials.toml`.
    Credentials,
    /// `config.toml`.
    Config,
}

/// What a file that is not there yet begins as.
pub const EMPTY: &str = "schema_version = 1\n";

/// One of the person's files as this run would leave it.
#[derive(Debug, Clone)]
pub struct File {
    /// Where it is, or would be.
    pub path: PathBuf,
    /// Its text as it was read; none where it is not there.
    pub before: Option<String>,
    /// What it would say.
    pub doc: DocumentMut,
    /// The entries of the same name the plan's replace.
    pub replaces: Vec<String>,
}

impl File {
    /// The file at `path`, which says `before`.
    ///
    /// # Errors
    ///
    /// Where that is no TOML.
    pub fn of(path: PathBuf, before: Option<String>) -> Result<Self, String> {
        let doc = document(before.as_deref(), &path)?;
        Ok(Self {
            path,
            before,
            doc,
            replaces: Vec::new(),
        })
    }

    /// The file at `path`, refused where `check`, the host's own reader, does
    /// not take what is there: one that does not parse is never written over.
    ///
    /// # Errors
    ///
    /// Why it is not read.
    pub fn read(
        path: PathBuf,
        check: impl Fn(&Path, &str) -> Result<(), String>,
    ) -> Result<Self, String> {
        let before = existing(&path)?;
        if let Some(text) = &before {
            check(&path, text).map_err(|why| {
                format!(
                    "{} does not parse, so it is not written over: {why}",
                    path.display()
                )
            })?;
        }
        Self::of(path, before)
    }

    /// What it would say.
    #[must_use]
    pub fn text(&self) -> String {
        self.doc.to_string()
    }

    /// Whether that is another than it says now.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.before.as_deref().unwrap_or(EMPTY) != self.text()
    }
}

/// The person's three files, read before anything is asked.
#[derive(Debug, Clone)]
pub struct Files {
    /// The person's configuration directory.
    pub dir: PathBuf,
    /// The system's configuration directory.
    pub system: Option<PathBuf>,
    /// `models.toml`.
    pub models: File,
    /// `credentials.toml`.
    pub credentials: File,
    /// `config.toml`, or why not, where the host sets it aside: a provider is set up all the
    /// same, and none of its settings are offered.
    pub config: Result<File, String>,
    /// Those of the person's others that a change is of, each whole.
    pub others: Vec<crate::other_files::Other>,
}

impl Files {
    /// Those in `dir`, the person's configuration directory, over the system's.
    ///
    /// # Errors
    ///
    /// Why the models or the credentials are not read.
    pub fn read(dir: PathBuf) -> Result<Self, String> {
        let system = oath_extensions::ExtensionDirectories::host().system;
        let models = File::read(dir.join(MODELS_FILE), |path, text| {
            first_run::check_models(system.as_deref(), path, text)
        })?;
        let credentials = File::read(dir.join(CREDENTIALS_FILE), first_run::check_credentials)?;
        let config = File::read(dir.join(CONFIG_FILE), first_run::check_config);
        Ok(Self {
            dir,
            system,
            models,
            credentials,
            config,
            others: Vec::new(),
        })
    }

    /// Files of these texts in `dir`, with no system beneath them: for a test.
    ///
    /// # Panics
    ///
    /// Where one of them is no TOML.
    #[must_use]
    pub fn of(
        dir: &Path,
        models: Option<&str>,
        credentials: Option<&str>,
        config: Option<&str>,
    ) -> Self {
        let file = |name: &str, text: Option<&str>| {
            File::of(dir.join(name), text.map(str::to_owned)).unwrap()
        };
        Self {
            dir: dir.to_owned(),
            system: None,
            models: file(MODELS_FILE, models),
            credentials: file(CREDENTIALS_FILE, credentials),
            config: Ok(file(CONFIG_FILE, config)),
            others: Vec::new(),
        }
    }

    /// Where they are.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.dir
    }

    /// The one `which` names.
    ///
    /// # Errors
    ///
    /// Why the host sets it aside.
    pub fn file(&self, which: Which) -> Result<&File, String> {
        match which {
            Which::Models => Ok(&self.models),
            Which::Credentials => Ok(&self.credentials),
            Which::Config => self.config.as_ref().map_err(Clone::clone),
        }
    }

    /// The same, to change.
    ///
    /// # Errors
    ///
    /// As [`Self::file`].
    pub fn file_mut(&mut self, which: Which) -> Result<&mut File, String> {
        match which {
            Which::Models => Ok(&mut self.models),
            Which::Credentials => Ok(&mut self.credentials),
            Which::Config => self.config.as_mut().map_err(|why| why.clone()),
        }
    }

    /// The files that changed, in the order they are written: a binding before
    /// the deployment that names it.
    #[must_use]
    pub fn changes(&self) -> Vec<(Which, &File)> {
        [Which::Credentials, Which::Models, Which::Config]
            .into_iter()
            .filter_map(|which| Some((which, self.file(which).ok()?)))
            .filter(|(_, file)| file.changed())
            .collect()
    }

    /// The other one at `name` beneath the person's configuration, read where it was not yet.
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub fn other(&mut self, name: &str) -> Result<&mut crate::other_files::Other, String> {
        let at = match self.others.iter().position(|one| one.name == name) {
            Some(at) => at,
            None => {
                let one = crate::other_files::Other::at(&self.dir, name)?;
                self.others.push(one);
                self.others.len() - 1
            }
        };
        Ok(&mut self.others[at])
    }

    /// Whether any changed.
    #[must_use]
    pub fn any_changed(&self) -> bool {
        !self.changes().is_empty() || self.others.iter().any(|one| one.changed())
    }

    /// Why the host would not read `which` as it stands, in its words.
    #[must_use]
    pub fn refusal(&self, which: Which) -> Option<String> {
        let file = self.file(which).ok()?;
        match which {
            Which::Models => first_run::models_refusal(self.system.as_deref(), &file.text()),
            Which::Credentials => first_run::check_credentials(&file.path, &file.text()).err(),
            Which::Config => first_run::config_refusal(&file.text()),
        }
    }

    /// Why the deployment that curates memory, if the files name one, could
    /// not.
    #[must_use]
    pub fn curator_refusal(&self) -> Option<String> {
        first_run::curator_refusal(
            self.system.as_deref(),
            &self.models.text(),
            &self.config.as_ref().ok()?.text(),
        )
    }
}

/// A file's text, `None` when absent; one that cannot be read is refused.
///
/// # Errors
///
/// Why it cannot be read.
pub fn existing(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "{} cannot be read, and is not written over: {e}",
            path.display()
        )),
    }
}

/// A person's file, opened for editing, a new one starting at schema 1.
fn document(before: Option<&str>, path: &Path) -> Result<DocumentMut, String> {
    let text = before.unwrap_or(EMPTY);
    text.parse::<DocumentMut>().map_err(|e| {
        format!(
            "{} does not parse, so it is not written over: {e}",
            path.display()
        )
    })
}

/// What a person answers to go back to a setting's default.
pub const DEFAULT: &str = "-";

/// What a person answers for a list with nothing in it, which is a value and
/// not the default.
pub const NONE: &str = "none";

/// The deployment being set up, whose settings are offered beside the
/// machine's.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    /// Its name, and its binding's.
    pub deployment: &'a str,
    /// Its model's configured name.
    pub model: &'a str,
    /// Whether its binding is an API key's.
    pub key: bool,
    /// Whether it is on a ChatGPT plan, which is asked as its account and paid by no token.
    pub plan: bool,
    /// Whose wire it speaks: a compatible server alone may be said to be on this
    /// host's network, and what a provider is asked to keep and to show is each
    /// one's own.
    pub provider: ProviderKind,
}

/// Where `setting` is: its file, and its path there; none where it is a
/// deployment's and there is none being set up, or not one this kind of
/// deployment has.
#[must_use]
pub fn located(setting: &Offered, subject: Option<Subject<'_>>) -> Option<(Which, Vec<String>)> {
    let (place, key) = setting.place();
    let entry =
        |section: &str, name: &str| vec![section.to_owned(), name.to_owned(), key.to_owned()];
    Some(match place {
        Place::Deployment => {
            let subject = subject.filter(|s| match key {
                "headers" | "identify" | "pricing" if s.plan => false,
                "local_network" | "request" => s.provider == ProviderKind::OpenaiCompatible,
                "prompt_cache" | "identify" => {
                    matches!(s.provider, ProviderKind::Anthropic | ProviderKind::Openai)
                }
                "thinking_shown" | "speed" => s.provider != ProviderKind::OpenaiCompatible,
                "inference_geo" => s.provider == ProviderKind::Anthropic,
                "verbosity" | "reasoning_mode" | "connection" => s.provider == ProviderKind::Openai,
                _ => true,
            })?;
            (Which::Models, entry("deployments", subject.deployment))
        }
        Place::Model => (Which::Models, entry("models", subject?.model)),
        Place::Routing => (Which::Models, vec!["routing".to_owned(), key.to_owned()]),
        Place::Credential => {
            let subject = subject.filter(|subject| subject.key)?;
            (Which::Credentials, entry("credentials", subject.deployment))
        }
        Place::Config => (Which::Config, key.split('.').map(str::to_owned).collect()),
    })
}

/// Put `value` at `path` under `root`, making the tables on the way, or take
/// what is there out; the comment beside a value it replaces is kept.
pub fn put(root: &mut Table, path: &[String], value: Option<Item>) {
    let Some((last, tables)) = path.split_last() else {
        return;
    };
    let mut at: &mut dyn TableLike = root;
    for name in tables {
        if at.get(name).is_none() {
            if value.is_none() {
                return;
            }
            let mut table = Table::new();
            table.set_implicit(true);
            table.decor_mut().set_prefix("\n");
            at.insert(name, Item::Table(table));
        }
        match at.get_mut(name).and_then(Item::as_table_like_mut) {
            Some(next) => at = next,
            None => return,
        }
    }
    let Some(mut value) = value else {
        at.remove(last);
        return;
    };
    if let (Some(old), Some(new)) = (at.get(last).and_then(Item::as_value), value.as_value_mut()) {
        *new.decor_mut() = old.decor().clone();
    }
    at.insert(last, value);
}

/// The value at `path` of `file` as it stands.
#[must_use]
pub fn held(file: &File, path: &[String]) -> Option<toml::Value> {
    held_in(&file.text(), path)
}

/// The value at `path` of a file that says `text`.
#[must_use]
pub fn held_in(text: &str, path: &[String]) -> Option<toml::Value> {
    let mut at = toml::Value::Table(toml::from_str(text).ok()?);
    for name in path {
        at = at.as_table_mut()?.remove(name)?;
    }
    Some(at)
}

/// Set `setting` to `value`, or back to its default, once the host's reader
/// takes the file it is in as it would then be; else why it does not, the file
/// left as it was.
///
/// # Errors
///
/// Why it is not set, in words that follow the setting's name.
pub fn set(
    files: &mut Files,
    subject: Option<Subject<'_>>,
    setting: &Offered,
    value: Option<Item>,
) -> Result<(), String> {
    let Some((which, path)) = located(setting, subject) else {
        return Err(match setting.place().0 {
            Place::Credential if subject.is_some() => {
                "is an API key's, and this deployment has none".to_owned()
            }
            _ if subject.is_some_and(|s| s.plan)
                && matches!(
                    setting.key,
                    "deployment.headers" | "deployment.identify" | "deployment.pricing"
                ) =>
            {
                "is no plan's: a ChatGPT plan is asked as its account, and is not paid by the \
                 token"
                    .to_owned()
            }
            _ if matches!(
                setting.key,
                "deployment.local_network" | "deployment.request"
            ) && subject.is_some() =>
            {
                "is a compatible server's alone".to_owned()
            }
            _ if subject.is_some() => match setting.key {
                "deployment.inference_geo" => "is Anthropic's alone",
                "deployment.verbosity" | "deployment.reasoning_mode" | "deployment.connection" => {
                    "is OpenAI's alone"
                }
                "deployment.speed" | "deployment.thinking_shown" => {
                    "is Anthropic's, OpenAI's and Google's: a compatible server has none"
                }
                _ => {
                    "is Anthropic's and OpenAI's alone: Google and a compatible server keep what \
                     they keep"
                }
            }
            .to_owned(),
            _ => "is a deployment's: set it as you set one up".to_owned(),
        });
    };
    let file = files.file_mut(which)?;
    let before = file.doc.clone();
    put(file.doc.as_table_mut(), &path, value);
    if let Some(why) = files.refusal(which) {
        files.file_mut(which)?.doc = before;
        return Err(why);
    }
    Ok(())
}

/// The table `section.name` of `file`, set to `entry` with what the one there
/// has of `kept`, the settings a person may have added to it, that `entry`
/// does not say; the entry named among those replaced when it held anything
/// else.
pub fn set_entry(file: &mut File, section: &str, name: &str, mut entry: Table, kept: &[&str]) {
    let top = file.doc.entry(section).or_insert_with(|| {
        let mut table = Table::new();
        table.set_implicit(true);
        Item::Table(table)
    });
    let Some(top) = top.as_table_mut() else {
        return;
    };
    if let Some(old) = top.get(name).and_then(Item::as_table_like) {
        for key in kept {
            if let Some(value) = old.get(key)
                && !entry.contains_key(key)
            {
                entry.insert(key, value.clone());
            }
        }
        let values = |table: &dyn TableLike| {
            table
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_string().trim().to_owned()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        if values(old) == values(&entry) {
            return;
        }
        file.replaces.push(format!(
            "[{section}.{}]",
            oath_inference::discovery::key(name)
        ));
    }
    if let Some(decor) = top
        .get(name)
        .and_then(Item::as_table)
        .map(|t| t.decor().clone())
    {
        *entry.decor_mut() = decor;
    }
    top.insert(name, Item::Table(entry));
}

/// A whole number, its thousands grouped or not.
///
/// # Errors
///
/// What is needed in its place.
pub fn whole(answer: &str, from: u64, to: u64) -> Result<i64, String> {
    answer
        .replace([',', '_'], "")
        .parse::<i64>()
        .ok()
        .filter(|n| u64::try_from(*n).is_ok_and(|n| (from..=to).contains(&n)))
        .ok_or_else(|| Takes::Whole { from, to }.in_words() + " is needed")
}

/// `answer` as `setting` takes it: as a person types it, or, for one that is a
/// list or a table, as the file would hold it. `themes` are those there are, by name, where
/// that is known: the host draws nothing, so whoever does says.
///
/// # Errors
///
/// What is needed in its place.
pub fn read(setting: &Offered, answer: &str, themes: Option<&[String]>) -> Result<Item, String> {
    let needed = || format!("{} is needed", setting.takes.in_words());
    let as_written = || {
        answer
            .parse::<Value>()
            .map_err(|_| "is not a list or a table as the file would hold it".to_owned())
    };
    let words = || shell_words(answer).ok_or_else(|| "a quote is left open".to_owned());
    let listed = |words: Vec<String>| Value::from(words.into_iter().collect::<Array>());
    let written = answer.starts_with(['[', '{']);
    let value = match setting.takes {
        Takes::YesNo => match answer.to_ascii_lowercase().as_str() {
            "y" | "yes" | "on" | "true" => true.into(),
            "n" | "no" | "off" | "false" => false.into(),
            _ => return Err(needed()),
        },
        Takes::Whole { from, to } => whole(answer, from, to)?.into(),
        Takes::Size | Takes::Text => answer.into(),
        Takes::Dollars => {
            let plain = answer.trim_start_matches('$').replace(',', "");
            plain
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n > 0.0)
                .ok_or_else(needed)?
                .into()
        }
        Takes::Theme => {
            if themes.is_some_and(|themes| !themes.iter().any(|name| name == answer)) {
                return Err(format!(
                    "there is no theme `{answer}`: `oath theme list` lists them"
                ));
            }
            answer.into()
        }
        Takes::OneOf(names) => names()
            .into_iter()
            .find(|name| name.eq_ignore_ascii_case(answer))
            .ok_or_else(needed)?
            .into(),
        Takes::SomeOf(_) | Takes::List | Takes::Program if written => as_written()?,
        Takes::SomeOf(_) | Takes::List if answer == NONE => Value::from(Array::new()),
        Takes::SomeOf(names) => {
            let known = names();
            let mut some = Vec::new();
            for word in answer.split([' ', ',']).filter(|word| !word.is_empty()) {
                let name = known
                    .iter()
                    .find(|name| name.eq_ignore_ascii_case(word))
                    .ok_or_else(needed)?;
                if !some.contains(name) {
                    some.push(name.clone());
                }
            }
            listed(some)
        }
        Takes::List | Takes::Program => listed(words()?),
        Takes::Pairs | Takes::Numbers(_) | Takes::Embedding | Takes::Checks if written => {
            as_written()?
        }
        Takes::Table => as_written()?,
        Takes::Pairs | Takes::Numbers(_) => {
            let mut table = InlineTable::new();
            for word in words()? {
                let (name, value) = word.split_once('=').ok_or_else(needed)?;
                let value = match setting.takes {
                    Takes::Numbers(names) => {
                        let name_known = names().iter().any(|known| known == name);
                        value
                            .parse::<Value>()
                            .ok()
                            .filter(|v| {
                                name_known && (v.is_integer() || v.is_float() || v.is_datetime())
                            })
                            .ok_or_else(needed)?
                    }
                    _ => value.into(),
                };
                table.insert(name, value);
            }
            table.into()
        }
        Takes::Embedding if answer == "local" => {
            let mut source = InlineTable::new();
            source.insert("local", true.into());
            source.into()
        }
        Takes::Embedding => {
            return Err(
                "is `local`, or { endpoint = ..., model = ..., dimensions = ... } for a server"
                    .to_owned(),
            );
        }
        Takes::Checks => return Err("is a list, [{ folder = ..., checks = [...] }]".to_owned()),
    };
    Ok(Item::Value(value))
}

/// `value` as a person would type it.
#[must_use]
pub fn shown(takes: Takes, value: &toml::Value) -> String {
    use toml::Value as V;
    match value {
        V::Boolean(true) => "yes".to_owned(),
        V::Boolean(false) => "no".to_owned(),
        V::Integer(n) => match (takes, u64::try_from(*n)) {
            (Takes::Size, Ok(bytes)) => size(bytes),
            (_, Ok(n)) => grouped(n),
            _ => n.to_string(),
        },
        V::String(text) => text.clone(),
        V::Array(items) if items.is_empty() => NONE.to_owned(),
        V::Array(items) if matches!(takes, Takes::Checks) => items
            .iter()
            .map(|entry| {
                let folder = quoted(entry.get("folder").and_then(V::as_str).unwrap_or(""));
                let checks: Vec<String> = entry
                    .get("checks")
                    .and_then(V::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(V::as_str)
                    .map(quoted)
                    .collect();
                format!("in {folder}, {}", checks.join("; "))
            })
            .collect::<Vec<_>>()
            .join("; "),
        V::Array(items) => items
            .iter()
            .map(|item| item.as_str().map_or_else(|| item.to_string(), quoted))
            .collect::<Vec<_>>()
            .join(" "),
        V::Table(_) if matches!(takes, Takes::Table) => value.to_string(),
        V::Table(entries) if entries.get("local") == Some(&V::Boolean(true)) => "local".to_owned(),
        V::Table(entries) => entries
            .iter()
            .map(|(name, value)| {
                let value = value.as_str().map_or_else(|| value.to_string(), quoted);
                format!("{}={value}", quoted(name))
            })
            .collect::<Vec<_>>()
            .join(" "),
        other => other.to_string(),
    }
}

/// `bytes` in the largest binary unit that holds it whole.
fn size(bytes: u64) -> String {
    [(40, "TiB"), (30, "GiB"), (20, "MiB"), (10, "KiB")]
        .into_iter()
        .find(|(shift, _)| bytes > 0 && bytes.trailing_zeros() >= *shift)
        .map_or_else(
            || format!("{bytes}B"),
            |(shift, unit)| format!("{}{unit}", bytes >> shift),
        )
}

/// `word` as one word [`shell_words`] reads back.
fn quoted(word: &str) -> String {
    let plain = !word.is_empty()
        && !word
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\'));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// The most cells [`difference`]'s line-by-line comparison fills; past it,
/// the lines between what the two texts share at their start and end are
/// shown removed and added whole. **Provisional**: a person's two files are
/// a few hundred lines, and four million cells are a few megabytes, held
/// for a moment.
const MAX_COMPARED: usize = 4_000_000;

/// The lines that differ between `before` and `after`, `-` and `+` each,
/// in order: a line both keep is never shown, so an entry added between
/// two the file has is shown added, and the entry after it unchanged.
/// `oath model add` writes every second deployment into a file setup
/// wrote, and with only the shared start and end left out, setup's own
/// deployment was shown removed and added again.
#[must_use]
pub fn difference(before: &str, after: &str) -> Vec<String> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let start = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let end = old[start..]
        .iter()
        .rev()
        .zip(new[start..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (old, new) = (&old[start..old.len() - end], &new[start..new.len() - end]);
    let mut out = Vec::new();
    if old.len().saturating_mul(new.len()) > MAX_COMPARED {
        out.extend(old.iter().map(|line| format!("- {line}")));
        out.extend(new.iter().map(|line| format!("+ {line}")));
        return out;
    }
    // `longest[i * width + j]`: how many lines `old[i..]` and `new[j..]`
    // keep in common, in order.
    let width = new.len() + 1;
    let mut longest = vec![0_usize; (old.len() + 1) * width];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            longest[i * width + j] = if old[i] == new[j] {
                longest[(i + 1) * width + j + 1] + 1
            } else {
                longest[(i + 1) * width + j].max(longest[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            i += 1;
            j += 1;
        } else if i < old.len()
            && (j == new.len() || longest[(i + 1) * width + j] >= longest[i * width + j + 1])
        {
            out.push(format!("- {}", old[i]));
            i += 1;
        } else {
            out.push(format!("+ {}", new[j]));
            j += 1;
        }
    }
    out
}

/// Write `text` to `path` whole: a `0600` temporary beside it, synced and
/// renamed, in a directory made `0700` where it is absent.
///
/// # Errors
///
/// The system's, that it could not be.
pub fn write_whole(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("it has no folder"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let temporary = dir.join(format!(".{name}.{}.partial", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let written = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&temporary, path))
        .and_then(|()| std::fs::File::open(dir)?.sync_all());
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(e);
    }
    Ok(())
}

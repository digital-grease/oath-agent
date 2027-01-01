//! What a person's and the machine's files come to: each setting's value and what set it.
//!
//! The files as the host holds them, as they are now, and as a change would have them are
//! three sets of the same texts, and each comes to values by the same rules: the command's flags
//! before a person's file, that before the machine's, that before the default; a deployment, a model
//! or the routing that both files have being the person's whole. What says what holds
//! ([`crate::about_oath`]) and what says what a change would do ([`crate::changing`]) read it here,
//! so that neither says what the other does not.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use oath_core::config_error::ConfigLayer;

use crate::effective::{FileKind, Watch};
use crate::options::{Offered, Place};
use crate::person_files;

/// What set a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum By {
    /// Nothing did.
    Default,
    /// The machine's file.
    System,
    /// The person's.
    Person,
    /// A flag of the command oath was started with.
    Command,
}

/// One value of a setting.
#[derive(Debug, Clone, PartialEq)]
pub struct Value {
    /// The deployment, model or binding it is of; none for one of the machine's.
    pub of: Option<String>,
    /// The value.
    pub value: toml::Value,
    /// What set it.
    pub by: By,
}

/// The three files' texts of one owner: `config.toml`, `models.toml`, `credentials.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Texts {
    /// `config.toml`.
    pub config: Option<String>,
    /// `models.toml`.
    pub models: Option<String>,
    /// `credentials.toml`.
    pub credentials: Option<String>,
}

impl Texts {
    fn of(&self, kind: FileKind) -> Option<&str> {
        match kind {
            FileKind::Config => self.config.as_deref(),
            FileKind::Models => self.models.as_deref(),
            FileKind::Credentials => self.credentials.as_deref(),
            _ => None,
        }
    }
}

/// Every layer there is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Layers {
    /// The person's files.
    pub person: Texts,
    /// The machine's.
    pub system: Texts,
    /// What the command's flags give, by key.
    pub flags: Vec<(String, serde_json::Value)>,
}

impl Layers {
    /// What `watch` holds.
    #[must_use]
    pub fn held(watch: &Watch) -> Self {
        Self::from_files(watch, |kind| watch.held_files(kind))
    }

    /// What the files say, as of its latest look.
    #[must_use]
    pub fn now(watch: &Watch) -> Self {
        Self::from_files(watch, |kind| watch.latest_files(kind))
    }

    fn from_files(
        watch: &Watch,
        files: impl Fn(FileKind) -> Vec<(PathBuf, ConfigLayer, String)>,
    ) -> Self {
        let text = |kind: FileKind, system: bool| {
            (files(kind).into_iter())
                .find(|(_, layer, _)| (*layer == ConfigLayer::System) == system)
                .map(|(_, _, text)| text)
        };
        let texts = |system: bool| Texts {
            config: text(FileKind::Config, system),
            models: text(FileKind::Models, system),
            credentials: text(FileKind::Credentials, system),
        };
        Self {
            person: texts(false),
            system: texts(true),
            flags: watch.flags().to_vec(),
        }
    }

    /// The texts of `kind`, the person's first.
    fn texts(&self, kind: FileKind) -> impl Iterator<Item = (By, &str)> {
        [(By::Person, &self.person), (By::System, &self.system)]
            .into_iter()
            .filter_map(move |(by, texts)| Some((by, texts.of(kind)?)))
    }

    /// The entries of `section` of `kind`, by name, each whole its owner's: the person's of one both
    /// have.
    #[must_use]
    pub fn entries(&self, kind: FileKind, section: &str) -> BTreeMap<String, (toml::Table, By)> {
        let mut out = BTreeMap::new();
        for (by, text) in self.texts(kind) {
            let Some(toml::Value::Table(entries)) =
                person_files::held_in(text, &[section.to_owned()])
            else {
                continue;
            };
            for (name, entry) in entries {
                if let toml::Value::Table(entry) = entry {
                    out.entry(name).or_insert((entry, by));
                }
            }
        }
        out
    }

    /// The values of `setting`: one of a setting of the machine's, and one for each deployment,
    /// model or binding that has one of its own.
    #[must_use]
    pub fn values(&self, setting: &Offered) -> Vec<Value> {
        let (place, key) = setting.place();
        let (kind, section) = match place {
            Place::Config => return self.config(key).into_iter().collect(),
            Place::Routing => {
                // The routing is one, a person's in the place of the machine's whole.
                let of = |text: &str| person_files::held_in(text, &["routing".to_owned()]);
                return self
                    .texts(FileKind::Models)
                    .find_map(|(by, text)| Some((by, of(text)?)))
                    .and_then(|(by, routing)| {
                        Some(Value {
                            of: None,
                            value: routing.get(key)?.clone(),
                            by,
                        })
                    })
                    .into_iter()
                    .collect();
            }
            Place::Deployment => (FileKind::Models, "deployments"),
            Place::Model => (FileKind::Models, "models"),
            Place::Credential => (FileKind::Credentials, "credentials"),
        };
        self.entries(kind, section)
            .into_iter()
            .filter_map(|(name, (entry, by))| {
                Some(Value {
                    of: Some(name),
                    value: entry.get(key)?.clone(),
                    by,
                })
            })
            .collect()
    }

    fn config(&self, key: &str) -> Option<Value> {
        let made = |value: &serde_json::Value| toml::Value::try_from(value).ok();
        let of = |value, by| Value {
            of: None,
            value,
            by,
        };
        if let Some((_, value)) = self.flags.iter().find(|(flag, _)| flag == key) {
            return Some(of(made(value)?, By::Command));
        }
        let path: Vec<String> = key.split('.').map(str::to_owned).collect();
        let mut set: Vec<Value> = self
            .texts(FileKind::Config)
            .filter_map(|(by, text)| Some(of(person_files::held_in(text, &path)?, by)))
            .collect();
        // Every file's checks are required, the machine's first.
        if key == "verify.required" && set.len() > 1 {
            let all = (set.iter().rev())
                .filter_map(|one| one.value.as_array())
                .flatten()
                .cloned()
                .collect();
            return Some(of(toml::Value::Array(all), By::Person));
        }
        if !set.is_empty() {
            return Some(set.remove(0));
        }
        let (_, value) = crate::instructions::default_entries()
            .into_iter()
            .find(|(default, _)| *default == key)?;
        Some(of(made(&value)?, By::Default))
    }

    /// The names of the deployments there are.
    #[must_use]
    pub fn deployments(&self) -> BTreeSet<String> {
        self.entries(FileKind::Models, "deployments")
            .into_keys()
            .collect()
    }
}

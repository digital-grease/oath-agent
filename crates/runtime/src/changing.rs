//! What a change of a person's settings would do, worked out before anybody is asked about it.
//!
//! A line of a file says little of what it does: one that names a deployment both files have
//! takes the machine's away whole, one that says a model is better moves work to it, and a limit
//! in dollars stops nothing where no deployment has a price. So `judge` compares what the
//! host holds, what the files say and what they would say ([`crate::layers`]), setting by setting,
//! and says every one that would be another; where each kind of work would go, asked of the
//! router itself; where a key would be sent; what the change would not do, for all that it says;
//! and what else waits in the files, which is no part of it.
//!
//! Whose the change is to apply ([`Whose`]) is that of its loosest part, judged against what
//! is held and against what the files say, whichever takes more care.
//!
//! Nothing outside is touched by it: no address is asked, no program is looked for or run, and what
//! was not checked is said ([`Judged::unchecked`]), since whoever proposed the change chose what it
//! names.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::inference::WorkloadClass;

use crate::effective::FileKind;
use crate::layers::{By, Layers};
use crate::options::{self, Offered, Place, Takes};
use crate::person_files;
use crate::whose::{Seen, Whose};

/// Who does each kind of work, by a set of files: the deployment, by its name.
pub type Work = Vec<(WorkloadClass, String)>;

/// One setting in effect that would be another.
#[derive(Debug, Clone)]
pub struct Changed {
    /// Its key; for something no row of the table speaks of, where it is in its file.
    pub key: String,
    /// The row that speaks of it.
    pub setting: Option<&'static Offered>,
    /// The deployment, model or binding it is of.
    pub of: Option<String>,
    /// What the host holds.
    pub held: Option<toml::Value>,
    /// What the files say.
    pub now: Option<toml::Value>,
    /// What they would say.
    pub would: Option<toml::Value>,
    /// Whose it is to apply.
    pub whose: Whose,
}

/// A kind of work that would go to another deployment, or to one where none did it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moved {
    /// The work.
    pub work: WorkloadClass,
    /// Who does it now.
    pub from: Option<String>,
    /// Who would.
    pub to: Option<String>,
    /// Whether only once what else waits in the files is taken up too.
    pub later: bool,
}

impl Moved {
    fn is_the_same(&self, other: &Self) -> bool {
        (self.work, &self.from, &self.to) == (other.work, &other.from, &other.to)
    }
}

/// The work that goes elsewhere between two answers of the router.
fn between<'w>(before: &'w Work, after: &'w Work, later: bool) -> impl Iterator<Item = Moved> + 'w {
    let of = |work: &Work, kind: WorkloadClass| {
        (work.iter())
            .find(|(one, _)| *one == kind)
            .map(|(_, name)| name.clone())
    };
    WorkloadClass::ALL
        .into_iter()
        .map(move |work| Moved {
            work,
            from: of(before, work),
            to: of(after, work),
            later,
        })
        .filter(|moved| moved.from != moved.to)
}

/// A deployment, a model or a way to sign in that comes or goes whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Came {
    /// What it is, as its settings' keys begin: `deployment`, `model`, `credential`.
    pub kind: &'static str,
    /// Its name.
    pub name: String,
    /// Whether it comes, and does not go.
    pub comes: bool,
}

impl Came {
    /// What it is, in words.
    #[must_use]
    pub fn what(&self) -> &'static str {
        match self.kind {
            "deployment" => "deployment",
            "model" => "model",
            _ => "way to sign in",
        }
    }

    /// What `one` is called among its own settings; none for a setting of anything else.
    #[must_use]
    pub fn own<'c>(&self, one: &'c Changed) -> Option<&'c str> {
        let (kind, key) = one.key.split_once('.')?;
        if one.setting.is_some() {
            return (kind == self.kind && one.of.as_deref() == Some(self.name.as_str()))
                .then_some(key);
        }
        // One the table has no row for says where it is in its file.
        (kind.strip_suffix('s') == Some(self.kind)).then_some(())?;
        key.strip_prefix(self.name.as_str())?.strip_prefix('.')
    }

    /// Whether `one` is a setting of it.
    #[must_use]
    pub fn has(&self, one: &Changed) -> bool {
        self.own(one).is_some()
    }
}

/// What a change would do.
#[derive(Debug, Clone)]
pub struct Judged {
    /// Every setting in effect that would be another.
    pub changes: Vec<Changed>,
    /// Those of the machine's own file among them, which its administrator set and which would no
    /// longer hold.
    pub loses: Vec<Changed>,
    /// The work that would go elsewhere.
    pub moves: Vec<Moved>,
    /// Where a key would be sent that it is not now, each in words.
    pub keys: Vec<String>,
    /// Every deployment, model and way to sign in there would be and is not, or is and would not be.
    pub entries: Vec<Came>,
    /// What it would not do, each in words.
    pub not: Vec<String>,
    /// What else the files say that the host does not go by, by key: no part of the change.
    pub waits: Vec<String>,
    /// What it names that nobody looked at.
    pub unchecked: Vec<String>,
    /// Whose it is to apply, as its loosest part is.
    pub whose: Whose,
}

/// Why a change that moves work is its person's own to make.
const WORK_MOVES: Whose = Whose::Hand("it moves work to another deployment");
/// Why one that sends a key elsewhere is.
const KEY_MOVES: Whose = Whose::Hand("a key would be sent somewhere it is not sent now");
/// Why one of something the table has no row for is.
const NOT_KNOWN: Whose = Whose::Hand("oath cannot tell what it would change");
/// Why one that could not be judged whole is.
const NOT_JUDGED: Whose = Whose::Hand("who would do which work could not be worked out");

/// One value there is, by what it is of.
type Values = BTreeMap<(usize, Option<String>), (toml::Value, By)>;

fn rows() -> Vec<&'static Offered> {
    options::GROUPS
        .iter()
        .flat_map(|group| group.settings)
        .collect()
}

fn values(rows: &[&'static Offered], layers: &Layers) -> Values {
    (rows.iter().enumerate())
        .flat_map(|(at, row)| {
            (layers.values(row).into_iter()).map(move |one| ((at, one.of), (one.value, one.by)))
        })
        .collect()
}

/// The sets of files a change is judged by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sets<'l> {
    /// What the host holds.
    pub held: &'l Layers,
    /// What it would hold once the change is taken up, and nothing else that waits.
    pub taken: &'l Layers,
    /// What the files say.
    pub now: &'l Layers,
    /// What they would say.
    pub would: &'l Layers,
    /// Each integration's and the plugins' texts, as they are.
    pub files: &'l [String],
    /// The same as they would be.
    pub files_after: &'l [String],
}

/// Who does each kind of work by a set of files, as the router has it, or why that cannot be told.
pub(crate) type Asked<'w> = &'w dyn Fn(&Layers) -> Result<Work, String>;

/// Who is asked of it.
#[derive(Clone, Copy)]
pub(crate) struct Routes<'w> {
    /// By the rules there are.
    pub before: Asked<'w>,
    /// By those there would be.
    pub after: Asked<'w>,
    /// Whether the change is of a rule that says who may be asked.
    pub ruled: bool,
}

/// What a change comes to, by `sets` of files; `routes` says who does each kind of work, and `free` is
/// what is free on the disk oath writes to.
#[must_use]
pub(crate) fn judge(sets: Sets<'_>, routes: Routes<'_>, free: Option<u64>) -> Judged {
    let Sets {
        held,
        taken,
        now,
        would,
        ..
    } = sets;
    let rows = rows();
    let (holds, says, comes) = (
        values(&rows, held),
        values(&rows, now),
        values(&rows, would),
    );
    let value = |of: &Values, at: &(usize, Option<String>)| of.get(at).map(|(v, _)| v.clone());
    let keys: BTreeSet<_> = says.keys().chain(comes.keys()).cloned().collect();
    let mut changes: Vec<Changed> = Vec::new();
    let mut loses = Vec::new();
    for at in keys {
        let (was, will) = (value(&says, &at), value(&comes, &at));
        if was == will {
            continue;
        }
        let row = rows[at.0];
        let is_held = value(&holds, &at);
        let changed = Changed {
            key: row.key.to_owned(),
            setting: Some(row),
            of: at.1.clone(),
            whose: (row.change.of(is_held.as_ref(), will.as_ref(), free)).or(row.change.of(
                was.as_ref(),
                will.as_ref(),
                free,
            )),
            held: is_held,
            now: was,
            would: will,
        };
        // Its administrator's, and taken away or another by a person's own file.
        if says.get(&at).is_some_and(|(_, by)| *by == By::System)
            && comes.get(&at).is_none_or(|(_, by)| *by != By::System)
        {
            loses.push(changed.clone());
        }
        changes.push(changed);
    }
    changes.extend(unspoken(now, would));

    let (mut moves, mut whose) = (Vec::new(), Whose::Yes);
    if touches_routing(&changes) || routes.ruled {
        // What the host goes by once it is taken up; and, where something else waits in the files,
        // what it would go by once that is too.
        let mut asked = vec![(held, taken, false)];
        if now != held {
            asked.push((now, would, true));
        }
        for (was, will, later) in asked {
            match ((routes.before)(was), (routes.after)(will)) {
                (Ok(before), Ok(after)) => {
                    let new: Vec<Moved> = between(&before, &after, later)
                        .filter(|one| !moves.iter().any(|other: &Moved| other.is_the_same(one)))
                        .collect();
                    moves.extend(new);
                }
                _ => whose = whose.or(NOT_JUDGED),
            }
        }
        if !moves.is_empty() {
            whose = whose.or(WORK_MOVES);
        }
    }
    let set = |layers, files| crate::keys_sent::Set { layers, files };
    let mut sent = crate::keys_sent::moved(set(held, sets.files), set(taken, sets.files_after));
    for one in crate::keys_sent::moved(set(now, sets.files), set(would, sets.files_after)) {
        // Told once, though it is sent elsewhere now by what is held and by what the files say.
        if !sent.iter().any(|(_, to)| *to == one.1) {
            sent.push(one);
        }
    }
    let keys: Vec<String> = sent.into_iter().map(|(said, _)| said).collect();
    if !keys.is_empty() {
        whose = whose.or(KEY_MOVES);
    }
    whose = changes.iter().fold(whose, |whose, one| whose.or(one.whose));
    let waits = says
        .keys()
        .chain(holds.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|at| value(&holds, at) != value(&says, at))
        .filter(|at| !(changes.iter()).any(|one| one.key == rows[at.0].key && one.of == at.1))
        .map(|at| rows[at.0].key.to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Judged {
        not: not_done(&changes, now, would),
        unchecked: unchecked(&changes),
        entries: come_and_gone(now, would),
        changes,
        loses,
        moves,
        keys,
        waits,
        whose,
    }
}

/// What comes whole and what goes whole between two sets of files.
fn come_and_gone(now: &Layers, would: &Layers) -> Vec<Came> {
    let mut out = Vec::new();
    for (kind, section, of) in [
        (FileKind::Models, "deployments", "deployment"),
        (FileKind::Models, "models", "model"),
        (FileKind::Credentials, "credentials", "credential"),
    ] {
        let (was, will) = (now.entries(kind, section), would.entries(kind, section));
        for name in was.keys().chain(will.keys()).collect::<BTreeSet<_>>() {
            if was.contains_key(name) != will.contains_key(name) {
                out.push(Came {
                    kind: of,
                    name: name.clone(),
                    comes: will.contains_key(name),
                });
            }
        }
    }
    out
}

/// Whether any of `changes` is of something a route is chosen by.
fn touches_routing(changes: &[Changed]) -> bool {
    changes.iter().any(|one| {
        one.key == "memory.curator"
            || one
                .setting
                .is_none_or(|row| !matches!(row.place().0, Place::Config))
    })
}

/// What the files would say at a place no row of the table speaks of, each by where it is.
fn unspoken(now: &Layers, would: &Layers) -> Vec<Changed> {
    let mut out = Vec::new();
    for (was, will, section) in [
        (&now.person.config, &would.person.config, FileKind::Config),
        (&now.person.models, &would.person.models, FileKind::Models),
        (
            &now.person.credentials,
            &would.person.credentials,
            FileKind::Credentials,
        ),
    ] {
        let flat = |text: &Option<String>| (text.as_deref()).and_then(leaves).unwrap_or_default();
        let (was, will) = (flat(was), flat(will));
        for path in was.keys().chain(will.keys()).collect::<BTreeSet<_>>() {
            if was.get(path) == will.get(path) || is_spoken_of(section, path) {
                continue;
            }
            out.push(Changed {
                key: path.join("."),
                setting: None,
                of: None,
                held: None,
                now: was.get(path).cloned(),
                would: will.get(path).cloned(),
                whose: NOT_KNOWN,
            });
        }
    }
    out
}

/// Every value `text` gives, by its path; `None` for one that is no TOML.
pub(crate) fn leaves(text: &str) -> Option<BTreeMap<Vec<String>, toml::Value>> {
    fn put(at: &[String], value: toml::Value, out: &mut BTreeMap<Vec<String>, toml::Value>) {
        match value {
            toml::Value::Table(entries) if !entries.is_empty() => {
                for (name, value) in entries {
                    let mut at = at.to_vec();
                    at.push(name);
                    put(&at, value, out);
                }
            }
            value => {
                out.insert(at.to_vec(), value);
            }
        }
    }
    let mut out = BTreeMap::new();
    put(
        &[],
        toml::Value::Table(toml::from_str(text).ok()?),
        &mut out,
    );
    out.retain(|path, value| {
        // A table with nothing in it says nothing.
        let empty = path.len() < 2 && value.as_table().is_some_and(toml::Table::is_empty);
        path.as_slice() != ["schema_version"] && !empty
    });
    Some(out)
}

/// Whether a row of the table speaks of what is at `path` of a file of `kind`.
fn is_spoken_of(kind: FileKind, path: &[String]) -> bool {
    let begins = |key: &str| {
        let key: Vec<&str> = key.split('.').collect();
        path.len() >= key.len() && key.iter().zip(path).all(|(a, b)| a == b)
    };
    let entry = |prefix: &str| {
        path.get(2)
            .is_some_and(|key| options::named(&format!("{prefix}.{key}")).is_some())
    };
    match (kind, path.first().map(String::as_str)) {
        (FileKind::Config, _) => rows()
            .iter()
            .any(|row| row.place().0 == Place::Config && begins(row.key)),
        (FileKind::Models, Some("deployments")) => entry("deployment"),
        (FileKind::Models, Some("models")) => entry("model"),
        (FileKind::Models, Some("routing")) => path
            .get(1)
            .is_some_and(|key| options::named(&format!("routing.{key}")).is_some()),
        (FileKind::Credentials, Some("credentials")) => entry("credential"),
        _ => false,
    }
}

/// The host an address names, as it is looked up, in ASCII alone, and said to be written in another
/// alphabet where it was: one that looks like a name its person knows may be another.
pub(crate) fn host_of(endpoint: &str) -> String {
    let rest = endpoint
        .split_once("://")
        .map_or(endpoint, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => (name, Some(port)),
        _ => (host, None),
    };
    let (name, otherwise) = oath_core::public_suffix::in_ascii(name)
        .unwrap_or_else(|| (name.escape_default().to_string(), !name.is_ascii()));
    let port = port.map(|port| format!(":{port}")).unwrap_or_default();
    let said = if otherwise {
        ", written in another alphabet's letters"
    } else {
        ""
    };
    format!("{name}{port}{said}")
}

/// What `changes` would not do for all that they say, as the files that say `would` stand.
fn not_done(changes: &[Changed], now: &Layers, would: &Layers) -> Vec<String> {
    let mut out = BTreeSet::new();
    let is = |key: &str| -> Option<toml::Value> {
        would
            .values(options::named(key)?)
            .into_iter()
            .next()
            .map(|one| one.value)
    };
    let deployments = would.entries(FileKind::Models, "deployments");
    let (had, has) = (granted(now), granted(would));
    for one in changes {
        // What the command was started with decides whatever a file says.
        if would.flags.iter().any(|(flag, _)| {
            one.key == *flag
                || one.key.starts_with(&format!("{flag}."))
                || (flag == "grants.default" && one.key.starts_with("grants."))
        }) {
            out.insert(format!(
                "`{}` is decided by the command oath was started with: this changes nothing \
                 while it runs",
                one.key
            ));
            continue;
        }
        let key = one.key.as_str();
        let section = key.split('.').next().unwrap_or(key);
        match key {
            "turn.max_cost" | "turn.unattended.max_cost" | "routing.cost_weight"
                if one.would.is_some()
                    && !deployments.is_empty()
                    && !deployments
                        .values()
                        .any(|(entry, _)| entry.contains_key("pricing")) =>
            {
                out.insert(format!(
                    "none of your deployments has a price, so `{key}` stops and weighs nothing: \
                     `turn.max_output_tokens` bounds what is written instead"
                ));
            }
            "grants.default" | "grants.also" | "grants.without" => {
                let has = |name: &str| has.iter().any(|one| one == name);
                let gone = |name: &str| had.iter().any(|one| one == name) && !has(name);
                // Whoever runs commands does by one what a tool of its own did.
                let files: Vec<&str> = [
                    ("filesystem.read", "read"),
                    ("filesystem.create", "make"),
                    ("filesystem.write", "change"),
                    ("filesystem.delete", "delete"),
                    ("filesystem.rename", "rename"),
                ]
                .into_iter()
                .filter(|(name, _)| gone(name))
                .map(|(_, does)| does)
                .collect();
                let (exec, start) = (has("process.exec"), has("process.spawn_background"));
                if (exec || start) && !files.is_empty() {
                    out.insert(format!(
                        "it still runs commands, and a command can {} your files",
                        files.join(", ")
                    ));
                }
                if gone("process.exec") && start {
                    out.insert("`process.start` still runs commands".to_owned());
                }
                if gone("process.spawn_background") && exec {
                    out.insert("`exec` still runs commands".to_owned());
                }
            }
            "deployment.region" | "deployment.service_tier" => {
                out.insert(format!(
                    "`{key}` is written down with each call and changes no request"
                ));
            }
            "shell.theme"
                if is("shell.folder_themes").and_then(|v| v.as_table().map(|t| !t.is_empty()))
                    == Some(true) =>
            {
                out.insert(
                    "a folder with a theme of its own keeps that: `shell.folder_themes`".to_owned(),
                );
            }
            _ if section == "undo"
                && key != "undo.enabled"
                && is("undo.enabled").and_then(|v| v.as_bool()) == Some(false) =>
            {
                out.insert(format!("undo is off, so `{key}` keeps nothing"));
            }
            _ if section == "browser"
                && key != "browser.max"
                && is("browser.max").and_then(|v| v.as_integer()) == Some(0) =>
            {
                out.insert(format!(
                    "your agents have no browser, so `{key}` does nothing"
                ));
            }
            _ if section == "search" && key != "search.by" && is("search.by").is_none() => {
                out.insert(format!(
                    "nobody is named to search the web, so `{key}` may do nothing"
                ));
            }
            _ => {}
        }
    }
    out.into_iter().collect()
}

/// The words of a list setting by `layers`, and whether a person's own file sets it.
pub(crate) fn words_of(layers: &Layers, key: &str) -> Option<(Vec<String>, By)> {
    let one = layers.values(options::named(key)?).into_iter().next()?;
    let words = (one.value.as_array()?.iter())
        .filter_map(|word| word.as_str().map(str::to_owned))
        .collect();
    Some((words, one.by))
}

/// What a session is granted by `layers`.
pub(crate) fn granted(layers: &Layers) -> Vec<String> {
    let words = |key: &str| words_of(layers, key).map(|(words, _)| words);
    crate::settings::granted(
        words("grants.default").as_deref(),
        &words("grants.also").unwrap_or_default(),
        &words("grants.without").unwrap_or_default(),
    )
}

/// What `changes` name that was not looked at: whoever proposed them chose it.
fn unchecked(changes: &[Changed]) -> Vec<String> {
    let mut out = BTreeSet::new();
    // What oath comes with is there.
    let defaults = crate::instructions::default_entries();
    let is_default = |one: &Changed| {
        let of = defaults.iter().find(|(key, _)| *key == one.key);
        of.and_then(|(_, value)| toml::Value::try_from(value).ok()) == one.would
    };
    for one in (changes.iter()).filter(|one| one.would.is_some() && !is_default(one)) {
        let last = one.key.rsplit('.').next().unwrap_or(&one.key);
        if last == "endpoint" || one.key == "search.address" {
            out.insert(format!(
                "whether a server answers at what `{}` names",
                one.key
            ));
        }
        if let Some(row) = one.setting {
            if matches!(row.takes, Takes::Program) || row.key == "browser.executable" {
                out.insert(format!("whether the program `{}` names is there", one.key));
            }
            if matches!(row.key, "sandbox.toolchains" | "sandbox.path") {
                out.insert(format!("whether each folder of `{}` is there", one.key));
            }
        }
    }
    out.into_iter().collect()
}

impl Changed {
    /// Whether applying it by hand takes its name typed out and not a letter: it names a program, or
    /// an address or a reader for what a person says, or gives an agent more.
    #[must_use]
    pub fn is_typed(&self) -> bool {
        matches!(self.whose, Whose::Hand(why) if options::TYPED.contains(&why))
            || self.setting.is_none()
    }

    /// Whether its values are not to be shown.
    #[must_use]
    pub fn is_kept_back(&self, to_agent: bool) -> bool {
        to_agent && self.setting.is_none_or(|row| row.seen == Seen::ThatItIsSet)
    }

    /// A value of it, for its person to read whole, and for an agent as its row says.
    #[must_use]
    pub fn shown(&self, value: Option<&toml::Value>, to_agent: bool) -> String {
        let Some(value) = value else {
            return "not set".to_owned();
        };
        if self.is_kept_back(to_agent) {
            return "set (not shown)".to_owned();
        }
        let shown = self.setting.map_or_else(
            || (value.as_str()).map_or_else(|| value.to_string(), str::to_owned),
            |row| person_files::shown(row.takes, value),
        );
        // A text of several words stands in quotes, so that none of it reads as the host's own.
        let measured = |row: &Offered| matches!(row.takes, Takes::Dollars | Takes::Size);
        let shown = match value.as_str() {
            Some(text)
                if !self.setting.is_some_and(measured)
                    && !(text.chars()).all(|c| c.is_alphanumeric() || "-_./:@%+~".contains(c)) =>
            {
                format!("\"{}\"", shown.replace('"', "\\\""))
            }
            _ => shown,
        };
        let shown = oath_core::text::reveal(&shown).into_owned();
        oath_core::secret::redact(&shown).into_owned()
    }
}

/// [`judge`] of files with nothing beside them, a change taken up being all of them.
#[cfg(test)]
pub(crate) fn judge_plain(
    held: &Layers,
    now: &Layers,
    would: &Layers,
    work: &dyn Fn(&Layers) -> Result<Work, String>,
    free: Option<u64>,
) -> Judged {
    let sets = Sets {
        held,
        taken: would,
        now,
        would,
        files: &[],
        files_after: &[],
    };
    let routes = Routes {
        before: work,
        after: work,
        ruled: false,
    };
    judge(sets, routes, free)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::Texts;

    fn layers(person: [&str; 3], system: [&str; 3]) -> Layers {
        let texts = |[config, models, credentials]: [&str; 3]| {
            let text =
                |text: &str| (!text.is_empty()).then(|| format!("schema_version = 1\n{text}"));
            Texts {
                config: text(config),
                models: text(models),
                credentials: text(credentials),
            }
        };
        Layers {
            person: texts(person),
            system: texts(system),
            flags: Vec::new(),
        }
    }

    /// The person's `config.toml` alone.
    fn config(text: &str) -> Layers {
        layers([text, "", ""], ["", "", ""])
    }

    fn judged(held: &Layers, now: &Layers, would: &Layers) -> Judged {
        judge_plain(held, now, would, &|_| Ok(Vec::new()), Some(1 << 40))
    }

    fn keys(all: &[Changed]) -> Vec<&str> {
        all.iter().map(|one| one.key.as_str()).collect()
    }

    // A limit let up in the file and not taken up is no looser for being there: what is judged is
    // the looser of what is held and what the file says.
    #[test]
    fn a_change_is_judged_against_what_is_held_and_what_the_file_says() {
        let cost = |of: &str| config(&format!("[turn]\nmax_cost = {of}\n"));
        let whose = |held: &str, now: &str, would: &str| {
            judged(&cost(held), &cost(now), &cost(would)).whose
        };
        assert!(matches!(
            whose("5.0", "5.0", "2.0"),
            Whose::Yes | Whose::Said(_)
        ));
        assert!(matches!(whose("5.0", "5.0", "9.0"), Whose::Hand(_)));
        assert!(matches!(whose("2.0", "9.0", "5.0"), Whose::Hand(_)));
        assert!(matches!(whose("9.0", "2.0", "5.0"), Whose::Hand(_)));
        // What the files say already is no change of theirs.
        assert!(
            judged(&cost("2.0"), &cost("9.0"), &cost("9.0"))
                .changes
                .is_empty()
        );
    }

    // The rest of a file that is not taken up is named, and is no part of it.
    #[test]
    fn what_else_waits_is_named_and_is_no_part_of_it() {
        let held = config("[turn]\nmax_cost = 2.0\n");
        let now = config("[turn]\nmax_cost = 2.0\n[grants]\ndefault = [\"filesystem.read\"]\n");
        let would = config(
            "[turn]\nmax_cost = 2.0\n[grants]\ndefault = [\"filesystem.read\"]\n\
             [shell]\ntheme = \"nord\"\n",
        );
        let judged = judged(&held, &now, &would);
        assert_eq!(keys(&judged.changes), ["shell.theme"]);
        assert_eq!(judged.waits, ["grants.default"]);
        assert_eq!(judged.whose, Whose::Yes);
        assert!(judged.unchecked.is_empty());
    }

    // A person's `[routing]` takes the machine's away whole, and a deployment of the same name the
    // machine's: each setting that goes with it is said, whichever line did it.
    #[test]
    fn what_a_line_takes_away_with_it_is_said() {
        const SYSTEM: &str = "[routing]\npreset = \"quality\"\nlatency_weight = 10\n\
                              [deployments.work]\nprovider = \"anthropic\"\nmodel = \"m\"\n\
                              timeout_seconds = 900\npolicy_tags = [\"REGION_US\"]\n";
        let before = layers(["", "", ""], ["", SYSTEM, ""]);
        let after = layers(
            [
                "",
                "[routing]\ncost_weight = 40\n[deployments.work]\nprovider = \"anthropic\"\n\
                 model = \"m\"\ntimeout_seconds = 900\n",
                "",
            ],
            ["", SYSTEM, ""],
        );
        let judged = judged(&before, &before, &after);
        let lost = keys(&judged.loses);
        for key in [
            "routing.preset",
            "routing.latency_weight",
            "deployment.policy_tags",
        ] {
            assert!(lost.contains(&key), "{lost:?}");
        }
        assert!(keys(&judged.changes).contains(&"routing.cost_weight"));
    }

    // What the table has no row for is by hand, wherever in the files it is, a whole deployment's
    // own place among them.
    #[test]
    fn what_no_row_speaks_of_is_by_hand() {
        let empty = config("");
        for (would, key) in [
            (config("[made]\nup = 1\n"), "made.up"),
            (
                layers(
                    ["", "[deployments.new]\nprovider = \"anthropic\"\n", ""],
                    ["", "", ""],
                ),
                "deployments.new.provider",
            ),
            (
                layers(["", "", "[credentials.x]\nprocess = true\n"], ["", "", ""]),
                "credentials.x.process",
            ),
        ] {
            let judged = judged(&empty, &empty, &would);
            assert_eq!(keys(&judged.changes), [key]);
            assert!(matches!(judged.whose, Whose::Hand(_)), "{key}");
        }
    }

    // Work that would go elsewhere, and a key sent where it was not, make a change its person's
    // own, whatever its rows say; and so does work nobody could tell of.
    #[test]
    fn a_change_that_moves_work_or_a_key_is_by_hand() {
        let quality = |of: u32| {
            layers(
                ["", &format!("[models.m]\nquality = {of}\n"), ""],
                ["", "", ""],
            )
        };
        let by = |layers: &Layers| {
            let name = if layers.person.models.as_deref().unwrap().contains("90") {
                "home"
            } else {
                "work"
            };
            Ok(vec![(WorkloadClass::AgentForeground, name.to_owned())])
        };
        let moved = judge_plain(&quality(50), &quality(50), &quality(90), &by, None);
        assert_eq!(
            moved.moves,
            [Moved {
                work: WorkloadClass::AgentForeground,
                from: Some("work".to_owned()),
                to: Some("home".to_owned()),
                later: false,
            }]
        );
        assert_eq!(moved.whose, WORK_MOVES);
        let stays = judge_plain(&quality(50), &quality(50), &quality(60), &by, None);
        assert!(stays.moves.is_empty() && stays.whose == Whose::Yes);
        let unknown = |_: &Layers| Err("no".to_owned());
        let untold = judge_plain(&quality(50), &quality(50), &quality(60), &unknown, None);
        assert_eq!(untold.whose, NOT_JUDGED);

        let sent = |to: &str| {
            layers(
                [
                    "",
                    &format!(
                        "[deployments.d]\nprovider = \"openai_compatible\"\nmodel = \"m\"\n\
                              credential = \"work\"\nendpoint = \"{to}\"\n"
                    ),
                    "[credentials.work]\ntype = \"API_KEY\"\n",
                ],
                ["", "", ""],
            )
        };
        let (here, there) = (
            sent("https://api.example.com/v1"),
            sent("https://me@g\u{430}teway.example.net:8443/v1"),
        );
        let judged = judged(&here, &here, &there);
        assert_eq!(
            judged.keys,
            ["your key `work`, now sent to api.example.com, would go to \
              xn--gteway-3nf.example.net:8443, written in another alphabet's letters"]
        );
        assert!(matches!(judged.whose, Whose::Hand(_)));
        assert_eq!(judged.unchecked.len(), 1);
    }

    // What a change would not do for all that it says is said.
    #[test]
    fn what_a_change_would_not_do_is_said() {
        const FREE: &str = "[deployments.d]\nprovider = \"anthropic\"\nmodel = \"m\"\n";
        let priced = format!("{FREE}pricing = {{ input = \"1\", output = \"2\" }}\n");
        let cost = |models: &str| {
            let before = layers(["", models, ""], ["", "", ""]);
            let after = layers(["[turn]\nmax_cost = 2.0\n", models, ""], ["", "", ""]);
            judged(&before, &before, &after).not
        };
        assert!(cost(FREE)[0].starts_with("none of your deployments has a price"));
        assert!(cost(&priced).is_empty());

        let grants = |of: &str| config(&format!("[grants]\ndefault = [{of}]\n"));
        let both = grants("\"process.exec\", \"process.spawn_background\"");
        assert_eq!(
            judged(&both, &both, &grants("\"process.spawn_background\"")).not,
            ["`process.start` still runs commands"]
        );

        let mut flagged = both.clone();
        flagged.flags = vec![(
            "grants.default".to_owned(),
            serde_json::json!(["process.exec"]),
        )];
        let mut after = grants("");
        after.flags.clone_from(&flagged.flags);
        // The flag decides, so no setting in effect is another.
        assert!(judged(&flagged, &flagged, &after).changes.is_empty());
    }
}

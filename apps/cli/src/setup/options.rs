//! Every other setting, offered: the list `oath setup` shows before it writes,
//! what each holds now and who set it, and an answer judged as it is typed.
//!
//! What is offered, and what each takes, is the host's table
//! ([`oath_runtime::options`]); this turns an answer into a value, puts it in
//! the file it belongs in as that file will be written, and has the host's own
//! reader judge the whole before going on, so a value the host would refuse is
//! never one a person finds out about later. `--set` gives the same answers
//! by flag.

use std::collections::BTreeSet;

use oath_core::process::shell_words;
use oath_runtime::effective::ValueSource;
use oath_runtime::first_run::{self, ProviderKind};
use oath_runtime::options::{self, ELSEWHERE, GROUPS, Group, Offered, Place, Takes, grouped};
use toml_edit::{Array, InlineTable, Item, Table, TableLike, Value};

use super::{Asker, File, Files, Which};
use crate::CliError;

/// What a person answers to go back to a setting's default.
pub(super) const DEFAULT: &str = "-";

/// What a person answers for a list with nothing in it, which is a value and
/// not the default.
const NONE: &str = "none";

/// The deployment being set up, whose settings are offered beside the
/// machine's.
#[derive(Debug, Clone, Copy)]
pub(super) struct Subject<'a> {
    /// Its name, and its binding's.
    pub(super) deployment: &'a str,
    /// Its model's configured name.
    pub(super) model: &'a str,
    /// Whether its binding is an API key's.
    pub(super) key: bool,
    /// Whether it is on a ChatGPT plan, which is asked as its account and paid by no token.
    pub(super) plan: bool,
    /// Whose wire it speaks: a compatible server alone may be said to be on this
    /// host's network, and what a provider is asked to keep and to show is each
    /// one's own.
    pub(super) provider: ProviderKind,
}

/// Where `setting` is: its file, and its path there; none where it is a
/// deployment's and there is none being set up, or not one this kind of
/// deployment has.
fn located(setting: &Offered, subject: Option<Subject<'_>>) -> Option<(Which, Vec<String>)> {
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
pub(super) fn put(root: &mut Table, path: &[String], value: Option<Item>) {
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
fn held(file: &File, path: &[String]) -> Option<toml::Value> {
    held_in(&file.text(), path)
}

/// The value at `path` of a file that says `text`.
pub(super) fn held_in(text: &str, path: &[String]) -> Option<toml::Value> {
    let mut at = toml::Value::Table(toml::from_str(text).ok()?);
    for name in path {
        at = at.as_table_mut()?.remove(name)?;
    }
    Some(at)
}

/// Set `setting` to `value`, or back to its default, once the host's reader
/// takes the file it is in as it would then be; else why it does not, the file
/// left as it was.
fn set(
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

/// Every `--set`, in order, and then what they say together.
pub(super) fn set_by_flags(
    files: &mut Files,
    subject: Option<Subject<'_>>,
    given: &[String],
) -> Result<(), CliError> {
    let refused = files.curator_refusal();
    let mut curator = false;
    for one in given {
        let (key, answer) = one.split_once('=').ok_or_else(|| {
            CliError::Usage(format!(
                "--set {one:?} is not a setting and its value, key=value"
            ))
        })?;
        let (key, answer) = (key.trim(), answer.trim());
        let setting = options::named(key).ok_or_else(|| {
            CliError::Usage(format!(
                "--set names no setting `{key}`: `oath setup --settings` lists every one"
            ))
        })?;
        let wrong = |why: String| CliError::Usage(format!("--set {key}: {why}"));
        let value = if answer == DEFAULT {
            None
        } else {
            Some(read(setting, answer).map_err(wrong)?)
        };
        set(files, subject, setting, value).map_err(wrong)?;
        curator |= key == "memory.curator";
    }
    // Judged once they are all in, since a curator is right only with its
    // deployment's workloads; one wrong already is not this run's to refuse.
    match files.curator_refusal() {
        Some(why) if curator || refused.is_none() => Err(CliError::Usage(why)),
        _ => Ok(()),
    }
}

/// Offer every setting, by what it is about, until the person goes on: with
/// `everything`, the machine's too, and else the deployment's and routing's
/// alone.
pub(super) fn offer(
    files: &mut Files,
    subject: Option<Subject<'_>>,
    everything: bool,
    asker: &Asker,
) -> Result<(), CliError> {
    if everything && let Err(why) = &files.config {
        println!("Your config.toml's settings are not offered: {why}");
    }
    let machine = everything && files.config.is_ok();
    let groups: Vec<(&Group, Vec<&Offered>)> = GROUPS
        .iter()
        .filter(|group| machine || !group.is_config())
        .map(|group| {
            let settings = group
                .settings
                .iter()
                .filter(|setting| located(setting, subject).is_some())
                .collect::<Vec<_>>();
            (group, settings)
        })
        .filter(|(_, settings)| !settings.is_empty())
        .collect();
    let what = if subject.is_some() {
        "Everything else"
    } else {
        "Every setting"
    };
    let mut changed: BTreeSet<&str> = BTreeSet::new();
    loop {
        println!();
        println!("{what} has a default that works. Look at any of it, change it, or go on:");
        for (n, (group, settings)) in groups.iter().enumerate() {
            let here = settings.iter().filter(|s| changed.contains(s.key)).count();
            let here = if here == 0 {
                String::new()
            } else {
                format!("  ({here} changed)")
            };
            println!("  {:>2}) {}{here}", n + 1, group.title);
        }
        println!(
            "  {:>2}) Set up elsewhere: MCP servers, rules, profiles, themes and more",
            groups.len() + 1
        );
        let Some(n) = asker.pick(
            "Settings (a number, or Enter to go on)",
            "--set",
            groups.len() + 1,
        )?
        else {
            return Ok(());
        };
        match groups.get(n) {
            Some((group, settings)) => {
                offer_group(files, subject, group, settings, &mut changed, asker)?;
            }
            None => elsewhere(files),
        }
    }
}

/// One subject's settings, each with what it holds, until the person goes back.
fn offer_group<'s>(
    files: &mut Files,
    subject: Option<Subject<'_>>,
    group: &Group,
    settings: &[&'s Offered],
    changed: &mut BTreeSet<&'s str>,
    asker: &Asker,
) -> Result<(), CliError> {
    println!();
    println!("{}", group.title);
    if let [only] = settings {
        if ask(files, subject, only, asker)? {
            changed.insert(only.key);
        }
        return Ok(());
    }
    loop {
        for (n, setting) in settings.iter().enumerate() {
            println!(
                "  {:>2}) {}: {}",
                n + 1,
                setting.key,
                now(files, subject, setting)
            );
            println!("        {}", setting.about);
        }
        let Some(n) = asker.pick(
            "Change (a number, or Enter to go back)",
            "--set",
            settings.len(),
        )?
        else {
            return Ok(());
        };
        if ask(files, subject, settings[n], asker)? {
            changed.insert(settings[n].key);
        }
        println!();
    }
}

/// One setting: what it does, takes and holds, and a new value for it, asked
/// again until the host would read it. Whether it was changed.
fn ask(
    files: &mut Files,
    subject: Option<Subject<'_>>,
    setting: &Offered,
    asker: &Asker,
) -> Result<bool, CliError> {
    println!("{}: {}", setting.key, setting.about);
    println!("  now: {}", now(files, subject, setting));
    let takes = match setting.takes {
        Takes::Theme => {
            let catalog = crate::theme::catalog();
            let names: Vec<&str> = catalog
                .entries()
                .into_iter()
                .map(|e| e.name.as_str())
                .collect();
            format!("one of {}", names.join(", "))
        }
        // A list of the answers, or questions of its own, needs no example.
        Takes::Checks | Takes::YesNo | Takes::OneOf(_) => setting.takes.in_words(),
        takes => format!("{}; for example, {}", takes.in_words(), setting.example),
    };
    println!("  takes: {takes}");
    loop {
        let prompt = match setting.takes {
            Takes::Checks => "Folder (Enter changes nothing, - requires none anywhere)",
            _ => "New value (Enter keeps it, - for the default)",
        };
        let answer = asker.line(prompt, "--set")?;
        if answer.is_empty() {
            return Ok(false);
        }
        let value = if answer == DEFAULT {
            None
        } else {
            let read = match setting.takes {
                Takes::Embedding if answer.starts_with("http") => embedding_server(&answer, asker)?,
                Takes::Checks if !answer.starts_with('[') => {
                    checks(files, setting, &answer, asker)?
                }
                _ => read(setting, &answer),
            };
            match read {
                Ok(value) => Some(value),
                Err(why) => {
                    println!("  {why}");
                    continue;
                }
            }
        };
        let refused = files.curator_refusal();
        let before = files.clone();
        if let Err(why) = set(files, subject, setting, value) {
            println!("  {why}");
            continue;
        }
        // The one setting that is right only with another: a curator is a
        // deployment that says it takes memory's work.
        if let Some(why) = files.curator_refusal()
            && (refused.is_none() || setting.key == "memory.curator")
        {
            println!("  {why}");
            *files = before;
            continue;
        }
        println!("  {} is now: {}", setting.key, now(files, subject, setting));
        remark(files, subject, setting);
        return Ok(true);
    }
}

/// What a person should know of the value just given, beside that it is
/// taken.
fn remark(files: &Files, subject: Option<Subject<'_>>, setting: &Offered) {
    let value =
        located(setting, subject).and_then(|(which, path)| held(files.file(which).ok()?, &path));
    match (setting.key, value) {
        ("sandbox.toolchains", Some(toml::Value::Array(folders))) => {
            let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
            for folder in folders.iter().filter_map(toml::Value::as_str) {
                if !options::toolchain_is_there(folder, home.as_deref()) {
                    println!("  {folder} is not there; it is left out until it is.");
                }
            }
        }
        ("memory.embedding", Some(toml::Value::Table(source))) if source.contains_key("local") => {
            println!("  Fetch the model with `oath memory install-embedder`.");
        }
        _ => {}
    }
}

/// An embedding server at `endpoint`: its model, its vectors' length, and the
/// key it needs.
fn embedding_server(endpoint: &str, asker: &Asker) -> Result<Result<Item, String>, CliError> {
    let needed = |answer: &str| {
        (!answer.is_empty())
            .then(|| answer.to_owned())
            .ok_or_else(|| "a name is needed".to_owned())
    };
    let model = asker.until(
        "Its model, by the name the server gives it",
        "--set",
        needed,
    )?;
    let dimensions = asker.until("The length of its vectors", "--set", |answer| {
        whole(answer, 1, u64::from(u16::MAX))
    })?;
    let credential = asker.line(
        "Its key, by the name `oath model key set` keeps it under (Enter if it needs none)",
        "--set",
    )?;
    let near = super::plain_http_off_loopback(endpoint)
        && asker.confirm(
            "Is it on this host's network (plain HTTP is confined to it)?",
            false,
            "--set",
        )?;
    let mut source = InlineTable::new();
    source.insert("endpoint", endpoint.into());
    if near {
        source.insert("local_network", true.into());
    }
    source.insert("model", model.into());
    source.insert("dimensions", dimensions.into());
    if !credential.is_empty() {
        source.insert("credential", credential.into());
    }
    Ok(Ok(Item::Value(source.into())))
}

/// The person's required checks with `folder`'s as they now type them, a
/// command a line; none takes the folder's out.
fn checks(
    files: &Files,
    setting: &Offered,
    folder: &str,
    asker: &Asker,
) -> Result<Result<Item, String>, CliError> {
    if !folder.starts_with('/') {
        return Ok(Err("a folder's full path is needed, from /".to_owned()));
    }
    println!("  Each command as the verifier would run it; Enter when there are no more.");
    let mut commands = Array::new();
    loop {
        let command = asker.line("Command", "--set")?;
        if command.is_empty() {
            break;
        }
        commands.push(command);
    }
    let mut entries = Array::new();
    let kept =
        located(setting, None).and_then(|(which, path)| held(files.file(which).ok()?, &path));
    for entry in kept.iter().filter_map(toml::Value::as_array).flatten() {
        if entry.get("folder").and_then(toml::Value::as_str) != Some(folder)
            && let Ok(entry) = entry.to_string().parse::<Value>()
        {
            entries.push(entry);
        }
    }
    if !commands.is_empty() {
        let mut entry = InlineTable::new();
        entry.insert("folder", folder.into());
        entry.insert("checks", commands.into());
        entries.push(entry);
    }
    Ok(Ok(Item::Value(entries.into())))
}

/// A whole number, its thousands grouped or not.
fn whole(answer: &str, from: u64, to: u64) -> Result<i64, String> {
    answer
        .replace([',', '_'], "")
        .parse::<i64>()
        .ok()
        .filter(|n| u64::try_from(*n).is_ok_and(|n| (from..=to).contains(&n)))
        .ok_or_else(|| Takes::Whole { from, to }.in_words() + " is needed")
}

/// `answer` as `setting` takes it: as a person types it, or, for one that is a
/// list or a table, as the file would hold it.
pub(super) fn read(setting: &Offered, answer: &str) -> Result<Item, String> {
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
            let catalog = crate::theme::catalog();
            if !catalog.entries().iter().any(|entry| entry.name == answer) {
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

/// What `setting` holds now, as a person would type it, and whose it is.
fn now(files: &Files, subject: Option<Subject<'_>>, setting: &Offered) -> String {
    if setting.place().0 != Place::Config {
        let value = located(setting, subject)
            .and_then(|(which, path)| held(files.file(which).ok()?, &path));
        return value.map_or_else(
            || setting.unset.to_owned(),
            |value| shown(setting.takes, &value),
        );
    }
    let text = files
        .file(Which::Config)
        .map(File::text)
        .unwrap_or_default();
    let said: Vec<String> = first_run::in_effect(files.system.as_deref(), &text)
        .into_iter()
        .filter(|held| held.key == setting.key)
        .filter_map(|held| {
            let value = toml::Value::try_from(&held.value).ok()?;
            match held.source {
                ValueSource::Default => None,
                ValueSource::System => Some(format!(
                    "{}, set for everyone on this machine",
                    shown(setting.takes, &value)
                )),
                _ => Some(format!("{}, set by you", shown(setting.takes, &value))),
            }
        })
        .collect();
    if said.is_empty() {
        setting.unset.to_owned()
    } else {
        said.join("; and ")
    }
}

/// `value` as a person would type it.
pub(super) fn shown(takes: Takes, value: &toml::Value) -> String {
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
                let folder = entry.get("folder").and_then(V::as_str).unwrap_or("");
                let checks: Vec<&str> = entry
                    .get("checks")
                    .and_then(V::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(V::as_str)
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
                format!("{name}={value}")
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

/// What setup does not ask, and where each is set up.
fn elsewhere(files: &Files) {
    println!();
    println!(
        "Each of these has a file or a command of its own. A file is in {}:",
        files.directory().display()
    );
    for (what, how) in ELSEWHERE {
        println!("  {what}: {how}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODELS: &str = "schema_version = 1\n\
        [models.m]\nfamily = \"f\"\nversion = \"1\"\ncontext_limit = 1000000\noutput_limit = 90000\n\n\
        [models.sonnet]\nfamily = \"f\"\nversion = \"2\"\ncontext_limit = 1000000\noutput_limit = 90000\n\n\
        [deployments.compatible]\nmodel = \"m\"\nprovider = \"openai_compatible\"\n\
        provider_model = \"m\"\nendpoint = \"http://127.0.0.1:1/v1/chat/completions\"\n\
        credential = \"compatible\"\nworkloads = [\"AGENT_FOREGROUND\", \"MEMORY_EXTRACTION\"]\n";
    const CREDENTIALS: &str = "schema_version = 1\n\
        [credentials.compatible]\ndeployment = \"compatible\"\n\
        keyring = { service = \"oath\", account = \"compatible\" }\n";
    const SUBJECT: Option<Subject<'_>> = Some(Subject {
        deployment: "compatible",
        model: "m",
        key: true,
        plan: false,
        provider: ProviderKind::OpenaiCompatible,
    });

    fn files(config: Option<&str>) -> Files {
        serving(MODELS, config)
    }

    fn serving(models: &str, config: Option<&str>) -> Files {
        Files::of(
            std::path::Path::new("/home/someone/.config/oath"),
            Some(models),
            Some(CREDENTIALS),
            config,
        )
    }

    // Every setting offered takes the example it is offered with, by what a
    // person types and by the host's own reader, is then shown as in effect
    // and as theirs, and goes back to what it was: so nothing is offered that
    // cannot be set, and no key set is one `oath config show` leaves out.
    #[test]
    fn every_setting_takes_its_example_is_shown_and_goes_back() {
        for setting in GROUPS.iter().flat_map(|group| group.settings) {
            // A `PATH` entry is one inside a toolchain folder; and what a
            // provider is asked to keep, a provider's own deployment's.
            let whose = match setting.key {
                "deployment.prompt_cache"
                | "deployment.identify"
                | "deployment.thinking_shown"
                | "deployment.speed"
                | "deployment.inference_geo" => Some("anthropic"),
                "deployment.verbosity" | "deployment.reasoning_mode" | "deployment.connection" => {
                    Some("openai")
                }
                _ => None,
            };
            let own = whose.is_some();
            let theirs = MODELS
                .replace("openai_compatible", whose.unwrap_or("anthropic"))
                .replace(
                    "endpoint = \"http://127.0.0.1:1/v1/chat/completions\"\n",
                    "",
                );
            let mut files = serving(
                if own { &theirs } else { MODELS },
                (setting.key == "sandbox.path")
                    .then_some("schema_version = 1\n[sandbox]\ntoolchains = [\"~/.cargo\"]\n"),
            );
            let subject = SUBJECT.map(|s| Subject {
                provider: match whose {
                    Some("openai") => ProviderKind::Openai,
                    Some(_) => ProviderKind::Anthropic,
                    None => ProviderKind::OpenaiCompatible,
                },
                ..s
            });
            let was = now(&files, subject, setting);
            let texts = |files: &Files| {
                [Which::Models, Which::Credentials, Which::Config]
                    .map(|which| files.file(which).unwrap().text())
            };
            let before = texts(&files);
            set_by_flags(
                &mut files,
                subject,
                &[format!("{}={}", setting.key, setting.example)],
            )
            .unwrap_or_else(|why| panic!("{}: {why}", setting.key));
            assert_ne!(texts(&files), before, "{} wrote nothing", setting.key);
            let then = now(&files, subject, setting);
            // A table's entries are shown by name, and a number's thousands
            // grouped.
            let words = |text: &str| {
                let mut words: Vec<String> = text
                    .replace(',', "")
                    .split(' ')
                    .map(str::to_owned)
                    .collect();
                words.sort();
                words
            };
            if !matches!(setting.takes, Takes::Checks) {
                assert_eq!(
                    words(then.trim_end_matches(", set by you")),
                    words(setting.example),
                    "{} is shown as it is typed",
                    setting.key
                );
            }
            let required = matches!(setting.unset, "required");
            let back = set_by_flags(&mut files, subject, &[format!("{}=-", setting.key)]);
            assert_eq!(back.is_err(), required, "{}: {back:?}", setting.key);
            if !required && setting.key != "deployment.workloads" {
                assert_eq!(now(&files, subject, setting), was, "{}", setting.key);
            }
        }
    }

    // An answer the host would refuse is refused as it is typed, saying why,
    // and leaves the file as it was.
    #[test]
    fn an_answer_the_host_would_refuse_changes_nothing() {
        for (given, said) in [
            ("turn.max_model_calls=0", "a whole number from 1"),
            ("turn.max_model_calls=many", "a whole number from 1"),
            ("undo.keep_bytes=2GB", "unit"),
            ("shell.theme=no-such", "no theme"),
            ("shell.color=perhaps", "yes or no"),
            ("grants.default=filesystem.fly", "filesystem.read"),
            ("grants.default=[\"teleport.now\"]", "not a capability"),
            ("sandbox.toolchains=relative", "absolute"),
            ("sandbox.path=~/elsewhere/bin", "toolchains"),
            ("memory.curator=nowhere", "no models.toml declares"),
            ("memory.embedding=http://127.0.0.1:1/v1", "dimensions"),
            ("model.context_limit=-", "required"),
            ("deployment.slots=65", "from 1 to 64"),
            ("routing.preset=offline", "balanced"),
            ("no.such=1", "names no setting"),
            ("turn.reasoning", "key=value"),
        ] {
            let mut files = files(Some(
                "schema_version = 1\n[sandbox]\ntoolchains = [\"~/.cargo\"]\n",
            ));
            let error = set_by_flags(&mut files, SUBJECT, &[given.to_owned()])
                .expect_err(given)
                .to_string();
            assert!(error.contains(said), "{given}: {error}");
        }
        // A deployment's setting needs one; a key's, a deployment with a key.
        for (subject, given, said) in [
            (None, "deployment.slots=2", "as you set one up"),
            (
                SUBJECT.map(|s| Subject { key: false, ..s }),
                "credential.environment=A_KEY",
                "has none",
            ),
            (
                SUBJECT.map(|s| Subject {
                    provider: ProviderKind::Openai,
                    ..s
                }),
                "deployment.local_network=yes",
                "a compatible server's",
            ),
            (
                SUBJECT,
                "deployment.prompt_cache=long",
                "Anthropic's and OpenAI's",
            ),
            (SUBJECT, "deployment.verbosity=low", "OpenAI's alone"),
            (
                SUBJECT.map(|s| Subject {
                    key: false,
                    plan: true,
                    provider: ProviderKind::Openai,
                    ..s
                }),
                "deployment.identify=yes",
                "is no plan's",
            ),
            (
                SUBJECT,
                "deployment.speed=fast",
                "a compatible server has none",
            ),
        ] {
            let error = set_by_flags(&mut files(None), subject, &[given.to_owned()])
                .expect_err(given)
                .to_string();
            assert!(error.contains(said), "{given}: {error}");
        }
    }

    // A person's own lines are kept: their comments, their other keys, and the
    // comment beside a value changed; a table is made where there is none.
    #[test]
    fn a_change_keeps_the_persons_own_lines() {
        let mine = "schema_version = 1\n# mine\n[shell]\nhistory = 10 # few\nmouse = false\n";
        let mut files = files(Some(mine));
        set_by_flags(
            &mut files,
            None,
            &[
                "shell.history=2,000".to_owned(),
                "turn.unattended.max_model_calls=40".to_owned(),
                "grants.default=none".to_owned(),
            ],
        )
        .unwrap();
        assert_eq!(
            files.file(Which::Config).unwrap().text(),
            "schema_version = 1\n# mine\n[shell]\nhistory = 2000 # few\nmouse = false\n\n\
             [turn.unattended]\nmax_model_calls = 40\n\n[grants]\ndefault = []\n"
        );
    }

    // Each command and file `Set up elsewhere` names is one there is.
    #[test]
    fn what_is_set_up_elsewhere_names_commands_there_are() {
        use clap::CommandFactory as _;
        for (what, how) in ELSEWHERE {
            for command in how.split('`').skip(1).step_by(2) {
                let mut at = crate::Cli::command();
                for word in command.split(' ').skip(1) {
                    at = at
                        .find_subcommand(word)
                        .unwrap_or_else(|| panic!("{what}: `{command}`"))
                        .clone();
                }
            }
        }
    }
}

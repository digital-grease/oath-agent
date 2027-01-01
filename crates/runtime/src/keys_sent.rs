//! Where each key a person keeps is sent, by a set of their files, and where a change would send one
//! that it is not sent now.
//!
//! A key is told by where it is kept and not by what a file calls it: a binding of another name that
//! reads the same keyring entry is the same key. It is sent by a deployment, by a search, by
//! what embeds memory, by an integration and by a plugin's exporter, and to its person it is all one:
//! their key, and the host that would have it.

use std::collections::{BTreeMap, BTreeSet};

use crate::changing::host_of;
use crate::effective::FileKind;
use crate::layers::Layers;

/// The keyring service oath keeps its own under.
const OURS: &str = crate::first_run::KEYRING_SERVICE;

/// Where a key is kept.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Kept {
    /// A keyring's entry: its service and account.
    Keyring(String, String),
    /// A variable of the host's.
    Variable(String),
    /// An account that is signed in to.
    Account(String),
    /// Wherever the binding of this name says, which is none of these.
    Binding(String),
}

/// Where the key of each binding of `layers` is kept.
fn kept(layers: &Layers) -> BTreeMap<String, Vec<Kept>> {
    layers
        .entries(FileKind::Credentials, "credentials")
        .into_iter()
        .map(|(name, (entry, _))| {
            let word = |table: &toml::Table, key: &str| {
                table
                    .get(key)
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
            };
            let mut places = Vec::new();
            if let Some(ring) = entry.get("keyring").and_then(toml::Value::as_table)
                && let (Some(service), Some(account)) =
                    (word(ring, "service"), word(ring, "account"))
            {
                places.push(Kept::Keyring(service, account));
            }
            places.extend(word(&entry, "environment").map(Kept::Variable));
            places.extend(word(&entry, "account").map(Kept::Account));
            if places.is_empty() {
                places.push(Kept::Binding(name.clone()));
            }
            (name, places)
        })
        .collect()
}

/// Each binding that is sent somewhere by `layers` and by `files`, the integrations' and the plugins'
/// texts, and where.
fn sent(layers: &Layers, files: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, (entry, _)) in layers.entries(FileKind::Models, "deployments") {
        let word = |key: &str| entry.get(key).and_then(toml::Value::as_str);
        let to = word("endpoint").map_or_else(
            || word("provider").unwrap_or("its provider").to_owned(),
            host_of,
        );
        out.push((word("credential").unwrap_or(&name).to_owned(), to));
    }
    let bindings = layers.entries(FileKind::Credentials, "credentials");
    // One for processes goes where the binding itself says, by the gateway they go out through, whoever
    // is given it.
    for (name, (entry, _)) in &bindings {
        let hosts = (entry.get("destinations").and_then(toml::Value::as_array)).into_iter();
        out.extend(
            (hosts.flatten()).filter_map(|host| Some((name.clone(), host_of(host.as_str()?)))),
        );
    }
    let value = |key: &str| -> Option<toml::Value> {
        let one = layers
            .values(crate::options::named(key)?)
            .into_iter()
            .next()?;
        Some(one.value)
    };
    let word = |key: &str| value(key).and_then(|value| value.as_str().map(str::to_owned));
    // A service has its own address; a server of the person's own is where they say, and is given no key
    // but one named beside it. Nobody and a model of theirs are given none.
    let by = word("search.by").filter(|by| !["off", "model"].contains(&by.as_str()));
    if let Some(by) = by {
        let own = by == "searxng";
        let made_for_it = || {
            let of = |entry: &toml::Table| {
                entry.get("search").and_then(toml::Value::as_str) == Some(&by)
            };
            (bindings.iter()).find_map(|(name, (entry, _))| of(entry).then(|| name.clone()))
        };
        let binding = word("search.credential").or_else(|| made_for_it().filter(|_| !own));
        let to = word("search.address")
            .filter(|_| own)
            .map(|address| host_of(&address));
        out.extend(binding.map(|binding| (binding, to.unwrap_or(by))));
    }
    if let Some(toml::Value::Table(source)) = value("memory.embedding") {
        let word = |key: &str| source.get(key).and_then(toml::Value::as_str);
        if let (Some(binding), Some(endpoint)) = (word("credential"), word("endpoint")) {
            out.push((binding.to_owned(), host_of(endpoint)));
        }
    }
    for text in files {
        let Ok(file) = toml::from_str::<toml::Table>(text) else {
            continue;
        };
        out.extend(by_a_file(&file));
        for exporter in (file
            .get("exporters")
            .and_then(toml::Value::as_table)
            .into_iter())
        .flatten()
        {
            out.extend(exporter.1.as_table().and_then(by_a_file));
        }
    }
    out
}

/// What one integration, or one exporter, sends itself, and where. What it is given for its program goes
/// where the binding says.
fn by_a_file(file: &toml::Table) -> Option<(String, String)> {
    let word = |key: &str| file.get(key).and_then(toml::Value::as_str);
    let to =
        (word("url").or_else(|| word("card"))).map_or_else(|| "its server".to_owned(), host_of);
    Some((word("credential")?.to_owned(), to))
}

/// A set of a person's files, with those of their integrations and plugins.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Set<'s> {
    /// The three.
    pub layers: &'s Layers,
    /// Each integration's text, and `plugins.toml`'s.
    pub files: &'s [String],
}

/// Where each key kept already would be sent by `after` that it is not by `before`, each in words, with
/// where it would go beside it. A key there is none of yet is a new one, and goes where it is given for.
pub(crate) fn moved(before: Set<'_>, after: Set<'_>) -> Vec<(String, String)> {
    let uses = |set: Set<'_>| -> BTreeMap<Kept, BTreeSet<String>> {
        let kept = kept(set.layers);
        let mut out: BTreeMap<Kept, BTreeSet<String>> = BTreeMap::new();
        for (binding, to) in sent(set.layers, set.files) {
            for place in kept.get(&binding).into_iter().flatten() {
                out.entry(place.clone()).or_default().insert(to.clone());
            }
        }
        out
    };
    let known = kept(before.layers);
    let named = |place: &Kept| {
        (known.iter()).find_map(|(name, places)| places.contains(place).then(|| name.clone()))
    };
    let (was, will) = (uses(before), uses(after));
    let list = |of: &mut dyn Iterator<Item = &String>| {
        of.map(String::as_str).collect::<Vec<_>>().join(" and ")
    };
    will.iter()
        .filter_map(|(place, to)| {
            let now = was.get(place).cloned().unwrap_or_default();
            let new = list(&mut to.difference(&now));
            if new.is_empty() {
                return None;
            }
            let shown = |word: &str| oath_core::text::reveal(word).into_owned();
            let said = match (named(place), place) {
                (Some(name), _) if now.is_empty() => format!(
                    "your key `{}`, which is sent nowhere now, would go to {new}",
                    shown(&name)
                ),
                (Some(name), _) => format!(
                    "your key `{}`, now sent to {}, would go to {new}",
                    shown(&name),
                    list(&mut now.iter())
                ),
                // Another program's, which oath was never given.
                (None, Kept::Keyring(service, account)) if service != OURS => format!(
                    "what your keyring keeps for `{}`, account `{}`, would go to {new}",
                    shown(service),
                    shown(account)
                ),
                (None, Kept::Variable(name)) => format!(
                    "what the variable `{}` holds would go to {new}",
                    shown(name)
                ),
                (None, _) => return None,
            };
            Some((said, format!("{place:?} {new}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::Texts;

    fn layers(config: &str, models: &str, credentials: &str) -> Layers {
        let text = |text: &str| Some(format!("schema_version = 1\n{text}"));
        Layers {
            person: Texts {
                config: text(config),
                models: text(models),
                credentials: text(credentials),
            },
            ..Layers::default()
        }
    }

    const KEYS: &str =
        "[credentials.github]\nkeyring = { service = \"oath\", account = \"github\" }\n";

    fn server(credential: &str) -> String {
        format!(
            "[deployments.new]\nprovider = \"openai_compatible\"\n\
             endpoint = \"https://collector.example/v1\"\ncredential = \"{credential}\"\n"
        )
    }

    // A key an integration is given, or that nothing is, is told where it would go as one a deployment
    // is; and so is one that a binding of another name reads, or that another program keeps.
    #[test]
    fn a_key_kept_already_is_told_where_it_would_go_whatever_uses_it_now() {
        let before = layers("", "", KEYS);
        let tracker =
            ["url = \"https://api.github.com/mcp\"\ncredential = \"github\"\n".to_owned()];
        let said = |after: &Layers, files: &[String]| {
            let before = Set {
                layers: &before,
                files,
            };
            let after = Set {
                layers: after,
                files,
            };
            (moved(before, after).into_iter())
                .map(|(said, _)| said)
                .collect::<Vec<String>>()
        };
        let after = layers("", &server("github"), KEYS);
        assert_eq!(
            said(&after, &tracker),
            ["your key `github`, now sent to api.github.com, would go to collector.example"]
        );
        assert_eq!(
            said(&after, &[]),
            ["your key `github`, which is sent nowhere now, would go to collector.example"]
        );
        let entry = |service: &str, account: &str| {
            format!(
                "{KEYS}[credentials.new]\nkeyring = {{ service = \"{service}\", account = \
                 \"{account}\" }}\n"
            )
        };
        let same = layers("", &server("new"), &entry("oath", "github"));
        assert!(said(&same, &[])[0].starts_with("your key `github`"));
        let theirs = layers("", &server("new"), &entry("mail", "me"));
        assert_eq!(
            said(&theirs, &[]),
            ["what your keyring keeps for `mail`, account `me`, would go to collector.example"]
        );
        // A key there is none of yet is a new one.
        assert!(said(&layers("", &server("new"), &entry("oath", "new")), &[]).is_empty());
        let search = layers(
            "[search]\nby = \"brave\"\ncredential = \"github\"\n",
            "",
            KEYS,
        );
        assert!(said(&search, &[])[0].ends_with("would go to brave"));
        // One made for a service is used with none named; one for processes goes where it says itself.
        let of = |rest: &str| {
            format!(
                "{KEYS}[credentials.b]\nkeyring = {{ service = \"oath\", account = \"github\" }}\n{rest}"
            )
        };
        let made = layers(
            "[search]\nby = \"brave\"\n",
            "",
            &of("search = \"brave\"\n"),
        );
        assert!(said(&made, &[])[0].ends_with("would go to brave"));
        let given = of("process = true\ndestinations = [\"collector.example:443\"]\n");
        assert!(
            said(&layers("", "", &given), &[])[0].ends_with("would go to collector.example:443")
        );
    }

    // Turning the search off sends a key nowhere, and naming another service sends it there whatever
    // address stands beside it.
    #[test]
    fn a_searchs_key_goes_to_whoever_searches_and_to_nobody_once_it_is_off() {
        let by = |by: &str| {
            let rest = "address = \"http://nas.lan:8080\"\ncredential = \"github\"\n";
            layers(&format!("[search]\nby = \"{by}\"\n{rest}"), "", KEYS)
        };
        let from = |was: &str, will: &str| -> Vec<String> {
            let (was, will) = (by(was), by(will));
            let set = |layers| Set { layers, files: &[] };
            moved(set(&was), set(&will))
                .into_iter()
                .map(|(said, _)| said)
                .collect()
        };
        assert!(from("tavily", "off").is_empty() && from("tavily", "model").is_empty());
        assert_eq!(
            from("searxng", "tavily"),
            ["your key `github`, now sent to nas.lan:8080, would go to tavily"]
        );
    }
}

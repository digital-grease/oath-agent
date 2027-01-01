//! The catalog of well-known models: a dated data file of each provider's
//! models, a source of drafts and nothing more
//! (to **\[Q2\]**).
//!
//! The file is `crates/inference/catalog/models.toml`, embedded in the
//! binary: per entry the provider, the identifier its API knows, a family
//! and version, `context_limit` and `output_limit`, the capabilities the
//! provider's documentation states, the price it lists, the page it was checked
//! against and `checked`, the date someone read it. `oath setup`, `oath model add` and
//! `oath model discover` draft a `[models.<name>]` entry from one; the
//! person accepting the draft makes it their `DECLARED` claim, and the probe
//! records what it finds. Routing never reads the catalog, and it names no
//! model for any profile: it is not the router's registry,
//! [`crate::catalog`].
//!
//! It is refreshed by hand, as the public suffix list is, and
//! `scripts/check_model_catalog.py` checks its shape in CI. A draft from an
//! entry checked more than [`STALE_AFTER_DAYS`] before says so.

use oath_core::inference::{Modality, ProviderKind};
use oath_core::time::Timestamp;

use crate::configuration::{DeclaredPricing, read_pricing};

/// The catalog, as shipped.
pub const CATALOG: &str = include_str!("../catalog/models.toml");

/// The schema version of the catalog this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// How old an entry may be before a draft from it says so.
///
/// **Provisional**: about two model generations.
pub const STALE_AFTER_DAYS: u64 = 180;

/// The keys an entry holds.
pub const ENTRY_KEYS: &[&str] = &[
    "provider",
    "model",
    "family",
    "version",
    "context_limit",
    "output_limit",
    "modalities",
    "tools",
    "structured_output",
    "image_long_edge",
    "pricing",
    "flex",
    "documentation",
    "checked",
];

/// One well-known model, as the catalog gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownModel {
    /// The provider whose API serves it.
    pub provider: ProviderKind,
    /// The identifier its API knows it by, a deployment's `provider_model`.
    pub model: String,
    /// Its family.
    pub family: String,
    /// Its version within the family.
    pub version: String,
    /// Its context window, in tokens.
    pub context_limit: u64,
    /// The most it writes in one call, in tokens.
    pub output_limit: u64,
    /// What it takes.
    pub modalities: Vec<Modality>,
    /// Whether its documentation says it calls tools.
    pub tools: Option<bool>,
    /// Whether its documentation says it constrains output to a schema.
    pub structured_output: Option<bool>,
    /// The longest side, in pixels, its documentation says it reads an
    /// image at, where it says one.
    pub image_long_edge: Option<u32>,
    /// What its provider listed it at when it was checked, by the token on a
    /// key at the provider's own address.
    pub pricing: Option<DeclaredPricing>,
    /// Whether its provider serves a call of it that can wait at half the price.
    pub flex: bool,
    /// The page it was checked against.
    pub documentation: String,
    /// When it was checked, `YYYY-MM-DD`.
    pub checked: String,
}

impl KnownModel {
    /// Whether it takes sound and nothing else: a model that writes down what is said.
    #[must_use]
    pub fn only_hears(&self) -> bool {
        self.modalities == [Modality::Audio]
    }

    /// Whether it was checked more than [`STALE_AFTER_DAYS`] before `now`,
    /// or on a date that cannot be read, which is never taken as fresh.
    #[must_use]
    pub fn stale(&self, now: Timestamp) -> bool {
        let Ok(checked) = Timestamp::parse_rfc3339(&format!("{}T00:00:00Z", self.checked)) else {
            return true;
        };
        let age = now.saturating_duration_since(checked);
        age.as_secs() > STALE_AFTER_DAYS * 24 * 60 * 60
    }
}

/// Why the catalog could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the model catalog: {0}")]
pub struct CatalogError(String);

/// The catalog's entries, read from `text`.
///
/// # Errors
///
/// Returns [`CatalogError`] for a text that is not this build's catalog: an
/// unknown key, a provider whose API serves no published list (a compatible
/// server's models are whatever its operator loads), a limit that is not a
/// positive whole number or an output past its window, a date that is not
/// one, or an entry twice.
pub fn parse(text: &str) -> Result<Vec<KnownModel>, CatalogError> {
    let fail = |why: String| Err(CatalogError(why));
    let table: toml::Table = toml::from_str(text).map_err(|e| CatalogError(e.to_string()))?;
    if table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(SCHEMA_VERSION)
    {
        return fail("its schema_version is not 1".to_owned());
    }
    if let Some(key) = table
        .keys()
        .find(|k| !matches!(k.as_str(), "schema_version" | "model"))
    {
        return fail(format!("unknown key {key:?}"));
    }
    let Some(entries) = table.get("model").and_then(toml::Value::as_array) else {
        return fail("it lists no `[[model]]`".to_owned());
    };
    let mut out: Vec<KnownModel> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let at = |why: &str| CatalogError(format!("entry {}: {why}", index + 1));
        let entry = entry.as_table().ok_or_else(|| at("not a table"))?;
        if let Some(key) = entry.keys().find(|k| !ENTRY_KEYS.contains(&k.as_str())) {
            return Err(at(&format!("unknown key {key:?}")));
        }
        let text = |key: &str| {
            entry
                .get(key)
                .and_then(toml::Value::as_str)
                .filter(|v| !v.is_empty() && v.len() <= 256)
                .map(str::to_owned)
                .ok_or_else(|| at(&format!("`{key}` is required text")))
        };
        let limit = |key: &str| {
            entry
                .get(key)
                .and_then(toml::Value::as_integer)
                .and_then(|n| u64::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| at(&format!("`{key}` is a positive whole number")))
        };
        let flag = |key: &str| match entry.get(key) {
            None => Ok(None),
            Some(toml::Value::Boolean(b)) => Ok(Some(*b)),
            Some(_) => Err(at(&format!("`{key}` is true or false"))),
        };
        let provider = match text("provider")?.as_str() {
            "anthropic" => ProviderKind::Anthropic,
            "openai" => ProviderKind::Openai,
            "google" => ProviderKind::Google,
            _ => return Err(at("`provider` is anthropic, openai or google")),
        };
        let modalities = match entry.get("modalities") {
            None => vec![Modality::Text],
            Some(toml::Value::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .and_then(|name| {
                            serde_json::from_value::<Modality>(serde_json::Value::String(
                                name.to_owned(),
                            ))
                            .ok()
                        })
                        .ok_or_else(|| at("`modalities` names TEXT, IMAGE and the like"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(at("`modalities` is a list")),
        };
        // One that takes sound alone is sent it a part at a time, and its provider may say
        // neither.
        let limit = |key: &str, otherwise: u64| {
            if modalities == [Modality::Audio] && !entry.contains_key(key) {
                Ok(otherwise)
            } else {
                limit(key)
            }
        };
        let (context, output) = crate::configuration::HEARING_LIMITS;
        let context_limit = limit("context_limit", context)?;
        let output_limit = limit("output_limit", output)?;
        if output_limit > context_limit {
            return Err(at("`output_limit` is past `context_limit`"));
        }
        let checked = match entry.get("checked") {
            Some(toml::Value::Datetime(when))
                if when.date.is_some() && when.time.is_none() && when.offset.is_none() =>
            {
                when.to_string()
            }
            _ => return Err(at("`checked` is a date, YYYY-MM-DD")),
        };
        let documentation = text("documentation")?;
        if !documentation.starts_with("https://") {
            return Err(at("`documentation` is an https:// page"));
        }
        let image_long_edge = match entry.get("image_long_edge") {
            None => None,
            Some(value) => Some(
                value
                    .as_integer()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| (1..=oath_core::image::MAX_VIEW_SIDE).contains(n))
                    .ok_or_else(|| {
                        at(&format!(
                            "`image_long_edge` is a whole number from 1 to {}",
                            oath_core::image::MAX_VIEW_SIDE
                        ))
                    })?,
            ),
        };
        let pricing = match entry.get("pricing") {
            None => None,
            Some(toml::Value::Table(table)) if !table.contains_key("effective_from") => {
                let mut pricing = read_pricing(table).map_err(|why| at(&why))?;
                // As of the day it was read.
                pricing.effective_from =
                    Timestamp::parse_rfc3339(&format!("{checked}T00:00:00Z")).ok();
                Some(pricing)
            }
            Some(_) => {
                return Err(at(
                    "`pricing` is a table of prices, its date the entry's own",
                ));
            }
        };
        let model = KnownModel {
            provider,
            model: text("model")?,
            family: text("family")?,
            version: text("version")?,
            context_limit,
            output_limit,
            modalities,
            tools: flag("tools")?,
            structured_output: flag("structured_output")?,
            image_long_edge,
            pricing,
            flex: flag("flex")?.unwrap_or(false),
            documentation,
            checked,
        };
        if out
            .iter()
            .any(|m| m.provider == model.provider && m.model == model.model)
        {
            return Err(at("the same provider's model twice"));
        }
        out.push(model);
    }
    Ok(out)
}

/// The shipped catalog's entries; none if it could not be read, which its
/// tests forbid.
#[must_use]
pub fn catalog() -> &'static [KnownModel] {
    static PARSED: std::sync::OnceLock<Vec<KnownModel>> = std::sync::OnceLock::new();
    PARSED.get_or_init(|| parse(CATALOG).unwrap_or_default())
}

/// The shipped entries for `provider`, in the catalog's order. A ChatGPT
/// plan's models are OpenAI's.
#[must_use]
pub fn of(provider: ProviderKind) -> Vec<&'static KnownModel> {
    catalog()
        .iter()
        .filter(|m| m.provider == provider)
        .collect()
}

/// The shipped entry for `provider`'s `model`, if there is one: by its maker's own name,
/// whatever a cloud that serves it calls it.
#[must_use]
pub fn find(provider: ProviderKind, model: &str) -> Option<&'static KnownModel> {
    let own = crate::places::own_name(provider, model);
    catalog()
        .iter()
        .find(|m| m.provider == provider && m.model == own)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A model is known whichever cloud serves it, by each cloud's name for it.
    #[test]
    fn a_model_is_known_by_every_clouds_name_for_it() {
        let own = &of(ProviderKind::Anthropic)[0].model;
        for named in [
            own.clone(),
            format!("anthropic.{own}"),
            format!("global.anthropic.{own}"),
            format!("us.anthropic.{own}-v1:0"),
        ] {
            assert_eq!(
                find(ProviderKind::Anthropic, &named).unwrap().model,
                *own,
                "{named}"
            );
        }
        let own = &of(ProviderKind::Openai)[0].model;
        let named = format!("global.openai.{own}");
        assert_eq!(find(ProviderKind::Openai, &named).unwrap().model, *own);
        assert!(find(ProviderKind::Anthropic, "my-deployment").is_none());
    }

    // [Q2]: the shipped catalog reads, every provider's entries alike, and
    // holds no credential.
    #[test]
    fn the_shipped_catalog_reads_and_holds_no_credential() {
        let entries = parse(CATALOG).unwrap();
        assert!(!of(ProviderKind::Anthropic).is_empty());
        assert!(!of(ProviderKind::Openai).is_empty());
        // Each Anthropic model the catalog holds is Claude 4.7 or later, read
        // at 2,576 pixels by the provider's vision page of 2026-11-11; OpenAI's
        // states no native edge for its models.
        assert!(
            of(ProviderKind::Anthropic)
                .iter()
                .all(|m| m.image_long_edge == Some(2_576))
        );
        assert!(
            of(ProviderKind::Openai)
                .iter()
                .all(|m| m.image_long_edge.is_none())
        );
        assert_eq!(entries.len(), catalog().len());
        assert!(oath_core::secret::screen(CATALOG).is_ok());
    }

    // An entry it cannot vouch for is refused, not read.
    #[test]
    fn a_catalog_entry_out_of_shape_is_refused() {
        let good = "schema_version = 1\n[[model]]\nprovider = \"openai\"\nmodel = \"m\"\n\
                    family = \"f\"\nversion = \"1\"\ncontext_limit = 100\noutput_limit = 10\n\
                    documentation = \"https://example.com/m\"\nchecked = 2026-11-10\n";
        assert_eq!(parse(good).unwrap().len(), 1);
        for (from, to) in [
            ("provider = \"openai\"", "provider = \"openai_compatible\""),
            ("output_limit = 10", "output_limit = 1000"),
            ("context_limit = 100", "context_limit = 0"),
            ("output_limit = 10", "output_limit = 0"),
            ("checked = 2026-11-10", "checked = \"recently\""),
            ("checked = 2026-11-10", "checked = 2026-11-10T00:00:00Z"),
            ("https://example.com/m", "http://example.com/m"),
            ("version = \"1\"", "version = \"1\"\nkey = \"x\""),
            // A native edge is a whole number of pixels within the largest side
            // an image shown to a model may have.
            (
                "output_limit = 10",
                "output_limit = 10\nimage_long_edge = 0",
            ),
            (
                "output_limit = 10",
                "output_limit = 10\nimage_long_edge = 8001",
            ),
            (
                "output_limit = 10",
                "output_limit = 10\nimage_long_edge = \"2576\"",
            ),
        ] {
            assert!(parse(&good.replace(from, to)).is_err(), "{to}");
        }
        let edged = good.replace(
            "output_limit = 10",
            "output_limit = 10\nimage_long_edge = 8000",
        );
        assert_eq!(parse(&edged).unwrap()[0].image_long_edge, Some(8_000));
        let twice = format!("{good}{}", &good["schema_version = 1\n".len()..]);
        assert!(parse(&twice).is_err());
    }

    // A draft from an entry checked more than 180 days before says so, and a
    // date that cannot be read is never fresh.
    #[test]
    fn an_entry_checked_long_ago_is_stale() {
        let mut entry = catalog()[0].clone();
        entry.checked = "2026-01-01".to_owned();
        let at = |s: &str| Timestamp::parse_rfc3339(s).unwrap();
        assert!(!entry.stale(at("2026-06-29T00:00:00Z")));
        assert!(entry.stale(at("2026-07-01T00:00:00Z")));
        entry.checked = "someday".to_owned();
        assert!(entry.stale(at("2026-01-02T00:00:00Z")));
    }
}

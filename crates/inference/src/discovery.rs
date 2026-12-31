//! Discovery: what an endpoint says it serves, drafted as `models.toml`
//! entries for a person to accept.
//!
//! An endpoint is asked for its listing of models: `GET /v1/models`. For an
//! OpenAI-compatible server a context window is taken where the server
//! reports one, each way tried only when the listing's shape says which
//! server it is ([`CompatibleServer`]): vLLM's `max_model_len` on the
//! listing; llama.cpp's `n_ctx` from `/props`; Ollama's from `/api/show`.
//! Anthropic's listing reports `max_input_tokens` and `max_tokens`, read as
//! the window and the output limit; OpenAI's reports neither.
//!
//! A [`Draft`] joins what the endpoint reported with the shipped catalog's
//! entry for the model ([`crate::known_models`]), the endpoint's report
//! first. A value neither gives stays absent, the draft's text naming it as
//! required, and the host refuses a model without it, as it refuses any
//! (`configuration`'s `fn model`, unchanged). Every value is a report or a
//! catalog's; the person accepting the draft makes it their `DECLARED`
//! claim, and the probe records `DISCOVERED` and `VERIFIED`. A draft never holds
//! a credential, and the listing is asked with the binding's material through the
//! host's resolver, sent only as a header.

use std::time::Duration;

use http::{HeaderName, HeaderValue};
use oath_core::inference::{Modality, ProviderKind, valid_catalog_name};
use oath_core::time::Timestamp;
use serde_json::Value;

use crate::configuration::DeclaredPricing;
use crate::credential::Secret;
use crate::http::{HttpTransport, Reach};
use crate::known_models::{self, KnownModel};

/// How long one discovery request may take.
///
/// **Provisional**: a listing is one small request, and a person waits on
/// it.
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest answer read from a listing, `/props` or `/api/show`.
///
/// **Provisional**: OpenAI's listing of a hundred models is about 10 KiB.
pub const MAX_DISCOVERY_BYTES: usize = 1024 * 1024;

/// The most models one listing yields, and the most Ollama is asked about.
///
/// **Provisional**: more than any server a person runs serves at once.
pub const MAX_LISTED: usize = 500;

/// The most a Gemini model is drafted to write at once, which Google recommends for
/// an agent's work and one request of its writes at most.
const GOOGLE_ANSWER: u64 = 65_536;

/// Which server a compatible endpoint's listing says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatibleServer {
    /// vLLM: its entries carry `max_model_len`, or are `owned_by` `vllm`.
    Vllm,
    /// llama.cpp's server: `owned_by` `llamacpp`.
    LlamaCpp,
    /// Ollama: `owned_by` `library` or `ollama`.
    Ollama,
}

/// One model an endpoint listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The identifier it is served by, a deployment's `provider_model`.
    pub id: String,
    /// The name it is shown by, where the listing gives one.
    pub display_name: Option<String>,
    /// The window the endpoint reported, in tokens.
    pub context_limit: Option<u64>,
    /// The output limit the endpoint reported, in tokens.
    pub output_limit: Option<u64>,
}

/// What an endpoint listed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// Its models, in the order listed.
    pub models: Vec<Listed>,
    /// For a compatible endpoint, which server its listing said it is.
    pub server: Option<CompatibleServer>,
}

/// Why an endpoint could not be listed. Never carries material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    /// The endpoint is not one whose listing can be found from it.
    #[error("{0}")]
    Endpoint(String),
    /// The request did not come back.
    #[error("{url} could not be asked: {detail}")]
    Transport {
        /// What was asked.
        url: String,
        /// Why not.
        detail: String,
    },
    /// The endpoint refused.
    #[error("{url} answered {status}{}", if *.status == 401 || *.status == 403 {
        ": its credential was refused"
    } else { "" })]
    Refused {
        /// What was asked.
        url: String,
        /// Its status.
        status: u16,
    },
    /// The answer was not a listing.
    #[error("{url} did not answer with a list of models: {detail}")]
    Malformed {
        /// What was asked.
        url: String,
        /// What was wrong.
        detail: String,
    },
}

/// The listing's address for a deployment of `provider` at `endpoint`: the
/// API's `/models` beside the path a deployment calls (`/v1/messages`,
/// `/v1/responses`, `/v1/chat/completions`), or, for a compatible server
/// named by its base, `<base>/v1/models`.
///
/// # Errors
///
/// Returns [`DiscoveryError::Endpoint`] for an endpoint that is not an
/// `http` or `https` URL.
pub fn models_url(provider: ProviderKind, endpoint: &str) -> Result<String, DiscoveryError> {
    let base = origin(endpoint).ok_or_else(|| {
        DiscoveryError::Endpoint(format!("{endpoint:?} is not an http or https URL"))
    })?;
    let path = endpoint[base.len()..]
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    // Google lists by pages, of which one of this size holds every model.
    if let (Some(prefix), ProviderKind::Google) = (path.strip_suffix("/interactions"), provider) {
        return Ok(format!("{base}{prefix}/models?pageSize={MAX_LISTED}"));
    }
    let replaced = ["/messages", "/responses", "/chat/completions"]
        .iter()
        .find_map(|tail| path.strip_suffix(tail));
    let path = match (replaced, provider) {
        (Some(prefix), _) => format!("{prefix}/models"),
        (None, _) if path.ends_with("/v1") => format!("{path}/models"),
        (None, ProviderKind::OpenaiCompatible) => format!("{path}/v1/models"),
        (None, _) => format!("{path}/models"),
    };
    Ok(format!("{base}{path}"))
}

/// An `http` or `https` URL's scheme and authority, `http://host:port`.
#[must_use]
pub fn origin(endpoint: &str) -> Option<String> {
    let uri = endpoint.parse::<http::Uri>().ok()?;
    let scheme = uri
        .scheme_str()
        .filter(|s| matches!(*s, "http" | "https"))?;
    let authority = uri.authority()?;
    Some(format!("{scheme}://{authority}"))
}

/// The listing `body` holds, as `provider` answers it.
///
/// # Errors
///
/// Returns the reason for a body that is not a listing.
pub fn parse_listing(provider: ProviderKind, body: &[u8]) -> Result<Listing, String> {
    let value: Value = serde_json::from_slice(body).map_err(|_| "not JSON".to_owned())?;
    let list = if provider == ProviderKind::Google {
        "models"
    } else {
        "data"
    };
    let Some(entries) = value.get(list).and_then(Value::as_array) else {
        return Err(format!("no `{list}` list"));
    };
    let positive =
        |entry: &Value, key: &str| entry.get(key).and_then(Value::as_u64).filter(|n| *n > 0);
    let mut out = Listing::default();
    for entry in entries.iter().take(MAX_LISTED) {
        // Google lists what makes pictures and embeddings beside what writes.
        if provider == ProviderKind::Google
            && !entry["supportedGenerationMethods"]
                .as_array()
                .is_some_and(|all| all.iter().any(|method| method == "generateContent"))
        {
            continue;
        }
        let named = match provider {
            ProviderKind::Google => entry
                .get("name")
                .and_then(Value::as_str)
                .map(|name| name.strip_prefix("models/").unwrap_or(name)),
            _ => entry.get("id").and_then(Value::as_str),
        };
        let Some(id) = named
            .filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control))
        else {
            continue;
        };
        let display_name = entry
            .get(if provider == ProviderKind::Google {
                "displayName"
            } else {
                "display_name"
            })
            .and_then(Value::as_str)
            .filter(|n| n.len() <= 256 && !n.chars().any(char::is_control))
            .map(str::to_owned);
        let (context_limit, output_limit) = match provider {
            ProviderKind::Anthropic => (
                positive(entry, "max_input_tokens"),
                positive(entry, "max_tokens"),
            ),
            // A model that writes as long as its window does so in parts, and
            // this is what it is asked for in one.
            ProviderKind::Google => (
                positive(entry, "inputTokenLimit"),
                positive(entry, "outputTokenLimit").map(|most| most.min(GOOGLE_ANSWER)),
            ),
            ProviderKind::OpenaiCompatible => (positive(entry, "max_model_len"), None),
            _ => (None, None),
        };
        if provider == ProviderKind::OpenaiCompatible && out.server.is_none() {
            let owned_by = entry.get("owned_by").and_then(Value::as_str);
            out.server = if entry.get("max_model_len").is_some() || owned_by == Some("vllm") {
                Some(CompatibleServer::Vllm)
            } else {
                match owned_by {
                    Some("llamacpp") => Some(CompatibleServer::LlamaCpp),
                    Some("library" | "ollama") => Some(CompatibleServer::Ollama),
                    _ => None,
                }
            };
        }
        out.models.push(Listed {
            id: id.to_owned(),
            display_name,
            context_limit,
            output_limit,
        });
    }
    Ok(out)
}

/// llama.cpp's window from its `/props`: `default_generation_settings.n_ctx`,
/// or `n_ctx` at its top.
#[must_use]
pub fn llama_cpp_window(body: &[u8]) -> Option<u64> {
    let value: Value = serde_json::from_slice(body).ok()?;
    value
        .pointer("/default_generation_settings/n_ctx")
        .or_else(|| value.get("n_ctx"))
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
}

/// Ollama's window from its `/api/show`: the `num_ctx` the model's
/// parameters set, which is what it serves, else its `<architecture>.context_length`.
///
/// A model's own `num_ctx` is read first, since Ollama serves that window and cuts
/// what is past it; the probe's window check finds a window served shorter than
/// drafted.
#[must_use]
pub fn ollama_window(body: &[u8]) -> Option<u64> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let from_parameters = value
        .get("parameters")
        .and_then(Value::as_str)
        .and_then(|text| {
            text.lines().find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some("num_ctx"))
                    .then(|| words.next().and_then(|n| n.parse::<u64>().ok()))
                    .flatten()
            })
        });
    from_parameters
        .or_else(|| {
            value
                .get("model_info")
                .and_then(Value::as_object)
                .and_then(|info| {
                    info.iter()
                        .find(|(key, _)| key.ends_with(".context_length"))
                        .and_then(|(_, n)| n.as_u64())
                })
        })
        .filter(|n| *n > 0)
}

/// The headers that carry `credential` to `provider`'s listing.
fn credential_headers(
    provider: ProviderKind,
    credential: Option<&Secret>,
) -> Result<Vec<(HeaderName, HeaderValue)>, DiscoveryError> {
    let mut headers = Vec::new();
    if provider == ProviderKind::Anthropic {
        headers.push((
            HeaderName::from_static("anthropic-version"),
            HeaderValue::from_static(crate::anthropic::API_VERSION),
        ));
    }
    let Some(credential) = credential else {
        return Ok(headers);
    };
    let unusable =
        || DiscoveryError::Endpoint("the credential is not one a header can carry".to_owned());
    let bare = match provider {
        ProviderKind::Anthropic => Some("x-api-key"),
        ProviderKind::Google => Some("x-goog-api-key"),
        _ => None,
    };
    let (name, mut value) = match bare {
        Some(name) => (
            HeaderName::from_static(name),
            HeaderValue::from_str(credential.expose_to_send()).map_err(|_| unusable())?,
        ),
        None => (
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", credential.expose_to_send()))
                .map_err(|_| unusable())?,
        ),
    };
    value.set_sensitive(true);
    headers.push((name, value));
    Ok(headers)
}

/// Ask `provider`'s endpoint what it serves, with `credential` where it
/// needs one, connecting only where `reach` permits: its listing, and for a
/// compatible server whose listing says which it is, the window it serves.
///
/// # Errors
///
/// Returns [`DiscoveryError`] when the listing cannot be had. A window the
/// server's own page cannot give is left absent, not an error.
pub async fn list(
    transport: &dyn HttpTransport,
    provider: ProviderKind,
    endpoint: &str,
    credential: Option<&Secret>,
    reach: Reach,
) -> Result<Listing, DiscoveryError> {
    let url = models_url(provider, endpoint)?;
    let headers = credential_headers(provider, credential)?;
    let response = transport
        .get_limited(
            &url,
            headers.clone(),
            DISCOVERY_TIMEOUT,
            reach,
            MAX_DISCOVERY_BYTES,
        )
        .await
        .map_err(|e| DiscoveryError::Transport {
            url: url.clone(),
            detail: e.to_string(),
        })?;
    if response.status != 200 {
        return Err(DiscoveryError::Refused {
            url,
            status: response.status,
        });
    }
    let mut listing = parse_listing(provider, &response.body)
        .map_err(|detail| DiscoveryError::Malformed { url, detail })?;
    let Some(base) = origin(endpoint) else {
        return Ok(listing);
    };
    match listing.server {
        Some(CompatibleServer::LlamaCpp) => {
            let props = format!("{base}/props");
            if let Ok(answer) = transport
                .get_limited(
                    &props,
                    headers,
                    DISCOVERY_TIMEOUT,
                    reach,
                    MAX_DISCOVERY_BYTES,
                )
                .await
                && answer.status == 200
                && let Some(window) = llama_cpp_window(&answer.body)
            {
                for model in &mut listing.models {
                    model.context_limit.get_or_insert(window);
                }
            }
        }
        Some(CompatibleServer::Ollama) => {
            let show = format!("{base}/api/show");
            for model in &mut listing.models {
                let mut asked = headers.clone();
                asked.push((
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ));
                let body = serde_json::json!({ "model": model.id })
                    .to_string()
                    .into_bytes();
                if let Ok(answer) = transport
                    .post(&show, asked, body, DISCOVERY_TIMEOUT, reach)
                    .await
                    && answer.status == 200
                    && answer.body.len() <= MAX_DISCOVERY_BYTES
                    && let Some(window) = ollama_window(&answer.body)
                {
                    model.context_limit.get_or_insert(window);
                }
            }
        }
        Some(CompatibleServer::Vllm) | None => {}
    }
    Ok(listing)
}

/// Where a draft's catalog entry came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogNote {
    /// When it was checked, `YYYY-MM-DD`.
    pub checked: String,
    /// The page it was checked against.
    pub documentation: String,
    /// Whether it was checked more than
    /// [`known_models::STALE_AFTER_DAYS`] before.
    pub stale: bool,
}

/// A drafted `[models.<name>]` entry: what the endpoint reported and the
/// catalog gives, and nothing either does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// Its configured name.
    pub name: String,
    /// The identifier the provider serves it by.
    pub provider_model: String,
    /// Its family.
    pub family: String,
    /// Its version within the family.
    pub version: String,
    /// Its window, where reported or catalogued.
    pub context_limit: Option<u64>,
    /// Its output limit, where reported or catalogued.
    pub output_limit: Option<u64>,
    /// What it takes, where catalogued.
    pub modalities: Option<Vec<Modality>>,
    /// Whether it calls tools, where catalogued.
    pub tools: Option<bool>,
    /// Whether it constrains output to a schema, where catalogued.
    pub structured_output: Option<bool>,
    /// The longest side it reads an image at, where catalogued.
    pub image_long_edge: Option<u32>,
    /// What its provider lists it at, where catalogued: its deployment's, on a
    /// key at the provider's own address.
    pub pricing: Option<DeclaredPricing>,
    /// The catalog's entry it was drafted from, if any.
    pub catalog: Option<CatalogNote>,
    /// The values the endpoint reported, by key.
    pub reported: Vec<&'static str>,
}

/// A model's configured name from the identifier it is served by: its last
/// path segment, lowercase, every character a configured name cannot hold
/// a hyphen, at most 64 characters.
#[must_use]
pub fn configured_name(id: &str) -> String {
    let last = id.rsplit('/').next().unwrap_or(id);
    let mut name: String = last
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    name = name
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .chars()
        .take(64)
        .collect();
    if valid_catalog_name(&name) {
        name
    } else {
        "model".to_owned()
    }
}

/// A family and a version from an identifier no catalog entry names: the
/// name up to its first `-` or `:`, and the rest, or `unversioned`. Names,
/// not claims of what the model can do.
fn family_and_version(id: &str) -> (String, String) {
    let name = configured_name(id);
    match name.split_once(['-', ':']) {
        Some((family, version)) if !family.is_empty() && !version.is_empty() => {
            (family.to_owned(), version.to_owned())
        }
        _ => (name, "unversioned".to_owned()),
    }
}

/// Draft `provider`'s `provider_model`, from what `listed` reported and the
/// catalog's entry, the report first, as of `now` for the entry's age. A
/// ChatGPT plan's models are drafted as OpenAI's.
#[must_use]
pub fn draft(
    provider: ProviderKind,
    provider_model: &str,
    listed: Option<&Listed>,
    now: Timestamp,
) -> Draft {
    let known: Option<&KnownModel> = known_models::find(provider, provider_model);
    let (family, version) = known.map_or_else(
        || family_and_version(provider_model),
        |k| (k.family.clone(), k.version.clone()),
    );
    let mut reported = Vec::new();
    let mut take = |key: &'static str, from_listing: Option<u64>, from_catalog: Option<u64>| {
        if from_listing.is_some() {
            reported.push(key);
        }
        from_listing.or(from_catalog)
    };
    let context_limit = take(
        "context_limit",
        listed.and_then(|l| l.context_limit),
        known.map(|k| k.context_limit),
    );
    let output_limit = take(
        "output_limit",
        listed.and_then(|l| l.output_limit),
        known.map(|k| k.output_limit),
    );
    Draft {
        name: configured_name(provider_model),
        provider_model: provider_model.to_owned(),
        family,
        version,
        context_limit,
        output_limit,
        modalities: known.map(|k| k.modalities.clone()),
        tools: known.and_then(|k| k.tools),
        structured_output: known.and_then(|k| k.structured_output),
        image_long_edge: known.and_then(|k| k.image_long_edge),
        pricing: known.and_then(|k| k.pricing.clone()),
        catalog: known.map(|k| CatalogNote {
            checked: k.checked.clone(),
            documentation: k.documentation.clone(),
            stale: k.stale(now),
        }),
        reported,
    }
}

impl Draft {
    /// Whether it takes sound and nothing else: a model that writes down what is said.
    #[must_use]
    pub fn only_hears(&self) -> bool {
        self.modalities.as_deref() == Some(&[Modality::Audio])
    }

    /// Whether it holds both limits, without which the host refuses it.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.context_limit.is_some() && self.output_limit.is_some()
    }

    /// The lines that say where its values came from, and what it lacks.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(note) = &self.catalog {
            out.push(format!(
                "drafted from the model catalog, checked {} against {}",
                note.checked, note.documentation
            ));
            if note.stale {
                out.push(format!(
                    "that entry was checked more than {} days ago: check its limits against \
                     the provider's documentation",
                    known_models::STALE_AFTER_DAYS
                ));
            }
        }
        for key in &self.reported {
            out.push(format!("{key} as the endpoint reported it"));
        }
        for (key, value) in [
            ("context_limit", self.context_limit),
            ("output_limit", self.output_limit),
        ] {
            if value.is_none() {
                out.push(format!(
                    "{key} is required: the endpoint did not report it and the catalog has no \
                     entry; set it to the model's own limit, in tokens"
                ));
            }
        }
        out
    }

    /// Its `[models.<name>]` entry as `models.toml` text, its notes as
    /// comments above it and each missing limit a comment where its line
    /// goes, so the host refuses the entry until it is filled.
    #[must_use]
    pub fn to_toml(&self) -> String {
        let quoted = |s: &str| quote(s);
        let mut out = String::new();
        for note in self.notes() {
            out.push_str(&format!("# {note}\n"));
        }
        out.push_str(&format!("[models.{}]\n", key(&self.name)));
        out.push_str(&format!("family = {}\n", quoted(&self.family)));
        out.push_str(&format!("version = {}\n", quoted(&self.version)));
        for (name, value) in [
            ("context_limit", self.context_limit),
            ("output_limit", self.output_limit),
        ] {
            match value {
                Some(n) => out.push_str(&format!("{name} = {n}\n")),
                None => out.push_str(&format!("# {name} = <required>\n")),
            }
        }
        if let Some(modalities) = &self.modalities {
            let names: Vec<String> = modalities
                .iter()
                .filter_map(|m| serde_json::to_value(m).ok())
                .filter_map(|v| v.as_str().map(quoted))
                .collect();
            out.push_str(&format!("modalities = [{}]\n", names.join(", ")));
        }
        if let Some(tools) = self.tools {
            out.push_str(&format!("tools = {tools}\n"));
        }
        if let Some(structured) = self.structured_output {
            out.push_str(&format!("structured_output = {structured}\n"));
        }
        if let Some(edge) = self.image_long_edge {
            out.push_str(&format!("image_long_edge = {edge}\n"));
        }
        if let Some(pricing) = &self.pricing {
            out.push_str(&format!(
                "# its deployment's price on a key, as its provider listed it:\n# pricing = {}\n",
                pricing_toml(pricing)
            ));
        }
        out
    }
}

/// `pricing` as a file gives it, `{ input = 4, output = 20 }`, dated.
#[must_use]
pub fn pricing_toml(pricing: &DeclaredPricing) -> String {
    let mut given: Vec<String> = pricing
        .prices()
        .into_iter()
        .map(|(key, price)| format!("{key} = {price}"))
        .collect();
    if let Some(long) = &pricing.long {
        given.push(format!("long_over = {}", long.over_input_tokens));
    }
    if let Some(from) = pricing.effective_from {
        let from = from.to_string();
        given.push(format!(
            "effective_from = {}",
            from.split('T').next().unwrap_or(&from)
        ));
    }
    format!("{{ {} }}", given.join(", "))
}

/// `text` as a TOML basic string: JSON's escapes are TOML's.
#[must_use]
pub fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned())
}

/// `name` as a TOML key: bare where it can be, quoted where it holds a `.`.
#[must_use]
pub fn key(name: &str) -> String {
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        name.to_owned()
    } else {
        quote(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Timestamp {
        Timestamp::parse_rfc3339("2026-11-10T12:00:00Z").unwrap()
    }

    // The listing is beside the path a deployment calls.
    #[test]
    fn a_listing_is_asked_beside_the_path_a_deployment_calls() {
        let at = |p, e| models_url(p, e).unwrap();
        assert_eq!(
            at(
                ProviderKind::Anthropic,
                "https://api.anthropic.com/v1/messages"
            ),
            "https://api.anthropic.com/v1/models"
        );
        assert_eq!(
            at(ProviderKind::Openai, "https://api.openai.com/v1/responses"),
            "https://api.openai.com/v1/models"
        );
        assert_eq!(
            at(
                ProviderKind::OpenaiCompatible,
                "http://127.0.0.1:8080/v1/chat/completions"
            ),
            "http://127.0.0.1:8080/v1/models"
        );
        assert_eq!(
            at(ProviderKind::OpenaiCompatible, "http://127.0.0.1:11434"),
            "http://127.0.0.1:11434/v1/models"
        );
        assert_eq!(
            at(ProviderKind::OpenaiCompatible, "http://127.0.0.1:11434/v1/"),
            "http://127.0.0.1:11434/v1/models"
        );
        assert!(models_url(ProviderKind::OpenaiCompatible, "file:///etc/passwd").is_err());
        assert!(models_url(ProviderKind::OpenaiCompatible, "ftp://example.com/v1").is_err());
    }

    // A window is taken only where the server reports one, and which server it
    // is comes from the listing's shape.
    #[test]
    fn a_window_is_read_only_as_the_listings_shape_says() {
        let vllm = br#"{"data":[{"id":"Qwen/Qwen3-8B","owned_by":"vllm","max_model_len":32768}]}"#;
        let listing = parse_listing(ProviderKind::OpenaiCompatible, vllm).unwrap();
        assert_eq!(listing.server, Some(CompatibleServer::Vllm));
        assert_eq!(listing.models[0].context_limit, Some(32768));
        let llama = br#"{"data":[{"id":"m.gguf","owned_by":"llamacpp"}]}"#;
        let listing = parse_listing(ProviderKind::OpenaiCompatible, llama).unwrap();
        assert_eq!(listing.server, Some(CompatibleServer::LlamaCpp));
        assert_eq!(listing.models[0].context_limit, None);
        let ollama = br#"{"data":[{"id":"llama3.2:latest","owned_by":"library"}]}"#;
        assert_eq!(
            parse_listing(ProviderKind::OpenaiCompatible, ollama)
                .unwrap()
                .server,
            Some(CompatibleServer::Ollama)
        );
        let other = br#"{"data":[{"id":"x","owned_by":"someone","max_tokens":9}]}"#;
        let listing = parse_listing(ProviderKind::OpenaiCompatible, other).unwrap();
        assert_eq!(listing.server, None);
        assert_eq!(listing.models[0].output_limit, None);
        let anthropic =
            br#"{"data":[{"id":"claude-x","max_input_tokens":200000,"max_tokens":64000}]}"#;
        let listing = parse_listing(ProviderKind::Anthropic, anthropic).unwrap();
        assert_eq!(listing.models[0].context_limit, Some(200_000));
        assert_eq!(listing.models[0].output_limit, Some(64000));
        let openai = br#"{"data":[{"id":"gpt-x","max_model_len":5}]}"#;
        assert_eq!(
            parse_listing(ProviderKind::Openai, openai).unwrap().models[0].context_limit,
            None
        );
        assert_eq!(
            llama_cpp_window(br#"{"default_generation_settings":{"n_ctx":8192}}"#),
            Some(8192)
        );
        assert_eq!(llama_cpp_window(br#"{"n_ctx":4096}"#), Some(4096));
        assert_eq!(
            ollama_window(br#"{"parameters":"stop x\nnum_ctx 16384","model_info":{"llama.context_length":131072}}"#),
            Some(16384)
        );
        assert_eq!(
            ollama_window(br#"{"model_info":{"llama.context_length":131072}}"#),
            Some(131_072)
        );
        assert!(parse_listing(ProviderKind::Openai, b"[]").is_err());
        let control = b"{\"data\":[{\"id\":\"a\\u001b[2Jb\"},{\"id\":\"\"},{\"id\":\"kept\"}]}";
        let listing = parse_listing(ProviderKind::Openai, control).unwrap();
        assert_eq!(
            listing.models.len(),
            1,
            "an id a terminal would act on, or none, is left out"
        );
    }

    // A limit no server reported and no entry gives stays absent, named as
    // required, and the host refuses the draft until it is filled.
    #[test]
    fn an_unreported_limit_stays_absent_and_the_host_refuses_the_draft() {
        let listed = Listed {
            id: "qwen2.5-coder:7b".to_owned(),
            display_name: None,
            context_limit: Some(32768),
            output_limit: None,
        };
        let drafted = draft(
            ProviderKind::OpenaiCompatible,
            &listed.id,
            Some(&listed),
            now(),
        );
        assert!(!drafted.complete());
        let text = drafted.to_toml();
        assert!(text.contains("# output_limit = <required>"), "{text}");
        assert!(text.contains("output_limit is required"), "{text}");
        assert!(text.contains("context_limit = 32768"), "{text}");
        let file = format!("schema_version = 1\n{text}");
        let refused = crate::configuration::read(&file).unwrap_err().to_string();
        assert!(refused.contains("output_limit"), "{refused}");
        let filled = file.replace("# output_limit = <required>", "output_limit = 4096");
        assert_eq!(crate::configuration::read(&filled).unwrap().models.len(), 1);
    }

    // [Q2]: every catalog entry drafts a model the host's own reader takes,
    // holding no credential; an endpoint's report comes before the catalog's.
    #[test]
    fn every_catalog_entry_drafts_a_model_the_host_reads() {
        for known in known_models::catalog() {
            let drafted = draft(known.provider, &known.model, None, now());
            assert!(drafted.complete(), "{}", known.model);
            let file = format!("schema_version = 1\n{}", drafted.to_toml());
            assert!(oath_core::secret::screen(&file).is_ok());
            let read = crate::configuration::read(&file).unwrap();
            assert_eq!(read.models[0].context_limit, known.context_limit);
            assert_eq!(read.models[0].name, configured_name(&known.model));
            // A catalogued native edge reaches the person's file as the model's
            // own declaration.
            assert_eq!(
                read.models[0].capabilities.image_long_edge, known.image_long_edge,
                "{}",
                known.model
            );
        }
        // Its price is its deployment's to declare, so a model's draft gives it as
        // a line to take there.
        let known = known_models::find(ProviderKind::Anthropic, "claude-opus-5-6").unwrap();
        let text = draft(known.provider, &known.model, None, now()).to_toml();
        assert!(
            text.contains("\n# pricing = { input = 4, output = 20, cached_input = 0.2, "),
            "{text}"
        );
        assert!(text.contains("effective_from = 2026-"), "{text}");
        let known = &known_models::of(ProviderKind::Anthropic)[0];
        let listed = Listed {
            id: known.model.clone(),
            display_name: None,
            context_limit: Some(500),
            output_limit: None,
        };
        let drafted = draft(ProviderKind::Anthropic, &known.model, Some(&listed), now());
        assert_eq!(drafted.context_limit, Some(500));
        assert_eq!(drafted.output_limit, Some(known.output_limit));
        assert_eq!(drafted.reported, ["context_limit"]);
    }

    /// A transport answering from a table by path, recording what it was
    /// asked and with which headers.
    #[derive(Debug, Default)]
    struct Answers {
        by_path: std::collections::HashMap<&'static str, &'static str>,
        asked: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    }

    impl Answers {
        fn answer(
            &self,
            url: &str,
            headers: &[(HeaderName, HeaderValue)],
        ) -> crate::http::HttpResponse {
            self.asked.lock().unwrap().push((
                url.to_owned(),
                headers.iter().map(|(k, _)| k.as_str().to_owned()).collect(),
            ));
            let path = url.splitn(4, '/').nth(3).map_or("", |p| p);
            let body = self.by_path.get(format!("/{path}").as_str()).copied();
            crate::http::HttpResponse {
                status: if body.is_some() { 200 } else { 404 },
                headers: Vec::new(),
                body: body.unwrap_or("{}").as_bytes().to_vec(),
                peer: None,
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked
                .lock()
                .unwrap()
                .iter()
                .map(|(u, _)| u.clone())
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl HttpTransport for Answers {
        async fn post(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            _: Vec<u8>,
            _: Duration,
            _: Reach,
        ) -> Result<crate::http::HttpResponse, crate::http::TransportError> {
            Ok(self.answer(url, &headers))
        }

        async fn get(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            _: Duration,
            _: Reach,
        ) -> Result<crate::http::HttpResponse, crate::http::TransportError> {
            Ok(self.answer(url, &headers))
        }
    }

    // A server's own page is asked only when its listing says which server it
    // is, and the credential goes as a header alone.
    #[tokio::test]
    async fn a_servers_own_page_is_asked_only_as_its_listing_says() {
        let base = "http://127.0.0.1:9";
        let mut answers = Answers::default();
        answers.by_path.insert(
            "/v1/models",
            r#"{"data":[{"id":"m","owned_by":"someone"}]}"#,
        );
        answers.by_path.insert("/props", r#"{"n_ctx":4096}"#);
        let listing = list(
            &answers,
            ProviderKind::OpenaiCompatible,
            base,
            None,
            Reach::Anywhere,
        )
        .await
        .unwrap();
        assert_eq!(listing.models[0].context_limit, None);
        assert_eq!(answers.asked(), [format!("{base}/v1/models")]);

        let mut answers = Answers::default();
        answers.by_path.insert(
            "/v1/models",
            r#"{"data":[{"id":"m","owned_by":"llamacpp"}]}"#,
        );
        answers.by_path.insert("/props", r#"{"n_ctx":4096}"#);
        let listing = list(
            &answers,
            ProviderKind::OpenaiCompatible,
            base,
            None,
            Reach::Anywhere,
        )
        .await
        .unwrap();
        assert_eq!(listing.models[0].context_limit, Some(4096));
        assert_eq!(answers.asked()[1], format!("{base}/props"));

        let mut answers = Answers::default();
        answers.by_path.insert(
            "/v1/models",
            r#"{"data":[{"id":"m","owned_by":"library"}]}"#,
        );
        answers
            .by_path
            .insert("/api/show", r#"{"parameters":"num_ctx 2048"}"#);
        let listing = list(
            &answers,
            ProviderKind::OpenaiCompatible,
            base,
            None,
            Reach::Anywhere,
        )
        .await
        .unwrap();
        assert_eq!(listing.models[0].context_limit, Some(2048));

        let mut answers = Answers::default();
        answers
            .by_path
            .insert("/v1/models", r#"{"data":[{"id":"claude-x"}]}"#);
        let key = Secret::new("sk-ant-discovery-test-key-0123".to_owned());
        list(
            &answers,
            ProviderKind::Anthropic,
            "https://api.anthropic.com/v1/messages",
            Some(&key),
            Reach::Anywhere,
        )
        .await
        .unwrap();
        let asked = answers.asked.lock().unwrap().clone();
        assert_eq!(asked[0].0, "https://api.anthropic.com/v1/models");
        assert!(asked[0].1.contains(&"x-api-key".to_owned()), "{asked:?}");
        assert!(!asked[0].0.contains("sk-ant"));
        let refused = list(
            &Answers::default(),
            ProviderKind::Openai,
            base,
            None,
            Reach::Anywhere,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(refused, DiscoveryError::Refused { status: 404, .. }),
            "{refused:?}"
        );
    }

    // A draft from an entry checked more than 180 days before says so.
    #[test]
    fn a_draft_from_an_old_entry_says_so() {
        let known = &known_models::catalog()[0];
        let fresh = draft(known.provider, &known.model, None, now());
        assert!(
            !fresh.notes().iter().any(|n| n.contains("days ago")),
            "{:?}",
            fresh.notes()
        );
        let later = Timestamp::parse_rfc3339("2030-01-01T00:00:00Z").unwrap();
        let old = draft(known.provider, &known.model, None, later);
        assert!(
            old.notes()
                .iter()
                .any(|n| n.contains("more than 180 days ago")),
            "{:?}",
            old.notes()
        );
        assert!(old.to_toml().contains("more than 180 days ago"));
    }

    #[test]
    fn a_configured_name_is_one_the_host_takes() {
        assert_eq!(configured_name("Qwen/Qwen3-8B"), "qwen3-8b");
        assert_eq!(configured_name("llama3.2:latest"), "llama3.2-latest");
        assert_eq!(configured_name("--"), "model");
        assert_eq!(key("gpt-6.1-sol"), "\"gpt-6.1-sol\"");
        assert_eq!(key("claude-opus-5-5"), "claude-opus-5-5");
    }
}

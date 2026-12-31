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
use oath_core::inference::{Modality, ProviderKind, ReasoningIntensity, valid_catalog_name};
use oath_core::time::Timestamp;
use serde_json::Value;

use crate::aws::encoded;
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
    /// LM Studio: it answers a listing of its own, asked for only on this machine or its
    /// network.
    LmStudio,
}

impl CompatibleServer {
    /// How a person gives a model a larger window on it.
    #[must_use]
    pub const fn to_read_more(self) -> &'static str {
        match self {
            Self::Vllm => "start vLLM with a larger `--max-model-len`",
            Self::LlamaCpp => "start llama.cpp's server with a larger `--ctx-size`",
            Self::Ollama => {
                "start Ollama with `OLLAMA_CONTEXT_LENGTH=64000`, or give the model `num_ctx` in \
                 a Modelfile"
            }
            Self::LmStudio => "load the model in LM Studio with a larger context length",
        }
    }
}

/// One model an endpoint listed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listed {
    /// The identifier it is served by, a deployment's `provider_model`.
    pub id: String,
    /// The name it is shown by, where the listing gives one.
    pub display_name: Option<String>,
    /// The window the endpoint reported, in tokens.
    pub context_limit: Option<u64>,
    /// The output limit the endpoint reported, in tokens.
    pub output_limit: Option<u64>,
    /// What the endpoint reported it takes.
    pub modalities: Option<Vec<Modality>>,
    /// Whether the endpoint reported that it constrains output to a schema.
    pub structured_output: Option<bool>,
    /// Whether its provider said it is leaving, and when.
    pub leaving: Option<Leaving>,
    /// Whether the endpoint reported that it calls tools.
    pub tools: Option<bool>,
    /// The levels the endpoint reported it reasons at.
    pub reasoning: Option<Vec<ReasoningIntensity>>,
    /// The window the model could read, where its server serves it a smaller one or has not
    /// said which it serves.
    pub whole_window: Option<u64>,
    /// Which server of a person's own lists it.
    pub server: Option<CompatibleServer>,
}

/// The levels `values` name: each a word a server takes, or, for a model that only thinks or
/// does not, whether it does.
fn levels(values: &Value) -> Option<Vec<ReasoningIntensity>> {
    use ReasoningIntensity as R;
    let mut named: Vec<R> = values
        .as_array()?
        .iter()
        .filter_map(|value| match value {
            Value::Bool(true) => Some(R::Medium),
            Value::Bool(false) => Some(R::Off),
            Value::String(word) if ["none", "off"].contains(&word.as_str()) => Some(R::Off),
            Value::String(word) if word == "on" => Some(R::Medium),
            Value::String(word) => R::named(word),
            _ => None,
        })
        .collect();
    named.sort_unstable();
    named.dedup();
    (!named.is_empty()).then_some(named)
}

/// What a model that takes text, and pictures or sound where it says so, takes.
fn takes(sees: bool, hears: bool) -> Vec<Modality> {
    let mut all = vec![Modality::Text];
    all.extend(sees.then_some(Modality::Image));
    all.extend(hears.then_some(Modality::Audio));
    all
}

impl Listed {
    /// What Ollama's `/api/show` says of it.
    fn shown_by_ollama(&mut self, body: &[u8]) {
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            return;
        };
        self.context_limit = self.context_limit.or_else(|| ollama_window(body));
        if let Some(can) = value["capabilities"].as_array() {
            let able = |ability: &str| can.iter().any(|one| one == ability);
            self.tools = Some(able("tools"));
            self.modalities = Some(takes(able("vision"), able("audio")));
            if !able("thinking") {
                self.reasoning = Some(vec![ReasoningIntensity::Off]);
            }
        }
        if let Some(levels) = levels(&value["thinking"]["values"]) {
            self.reasoning = Some(levels);
        }
    }

    /// What llama.cpp's `/props` says of it.
    fn shown_by_llama_cpp(&mut self, body: &[u8]) {
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            return;
        };
        self.context_limit = self.context_limit.or_else(|| llama_cpp_window(body));
        let kinds = &value["modalities"];
        if kinds.is_object() {
            self.modalities = Some(takes(kinds["vision"] == true, kinds["audio"] == true));
        }
        let template = &value["chat_template_caps"];
        self.tools = template["supports_tools"].as_bool();
        self.reasoning = levels(&template["reasoning_effort_levels"]);
    }

    /// What `entry` of LM Studio's own listing says of it.
    fn shown_by_lm_studio(&mut self, entry: &Value) {
        let whole = entry["max_context_length"].as_u64().filter(|n| *n > 0);
        let loaded = entry["loaded_instances"]
            .as_array()
            .and_then(|all| all.first())
            .and_then(|one| one["config"]["context_length"].as_u64());
        self.context_limit = loaded.or(whole);
        self.whole_window = whole.filter(|whole| loaded != Some(*whole));
        let can = &entry["capabilities"];
        self.tools = can["trained_for_tool_use"].as_bool();
        self.modalities = can["vision"].as_bool().map(|sees| takes(sees, false));
        self.reasoning = levels(&can["reasoning"]["allowed_options"]);
    }

    /// Take `served` as the window its server gives it now.
    fn served_at(&mut self, served: u64) {
        self.whole_window = self.context_limit.filter(|whole| *whole > served);
        self.context_limit = Some(served);
    }
}

/// The window an agent's work wants at the least, by Ollama's own page for tools such as this.
pub const ROOM: u64 = 64_000;

/// Have the server at `endpoint` read `tokens` of `listed` at once, where it can be asked to:
/// Ollama by a model of its own made from this one, that name and what it reads in its name,
/// and LM Studio by loading it so. `listed` is then what serves so.
///
/// # Errors
///
/// Why not, in the server's words where it gave any.
pub async fn make_room(
    transport: &dyn HttpTransport,
    endpoint: &str,
    credential: Option<&Secret>,
    reach: Reach,
    tokens: u64,
    listed: &mut Listed,
) -> Result<(), String> {
    let base = origin(endpoint).ok_or("its address is not one")?;
    let mut headers = credential_headers(ProviderKind::OpenaiCompatible, credential)
        .map_err(|e| e.to_string())?;
    headers.push((
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    ));
    let (path, body, named) = match listed.server {
        Some(CompatibleServer::Ollama) => {
            let joined = if listed.id.contains(':') { '-' } else { ':' };
            let named = format!("{}{joined}oath-{tokens}", listed.id);
            (
                "/api/create",
                serde_json::json!({
                    "model": named,
                    "from": listed.id,
                    "parameters": { "num_ctx": tokens },
                    "stream": false,
                }),
                named,
            )
        }
        Some(CompatibleServer::LmStudio) => (
            "/api/v1/models/load",
            serde_json::json!({ "model": listed.id, "context_length": tokens }),
            listed.id.clone(),
        ),
        _ => return Err("its server takes that only as it is started".to_owned()),
    };
    let answer = transport
        .post(
            &format!("{base}{path}"),
            headers,
            body.to_string().into_bytes(),
            LOADING,
            reach,
        )
        .await
        .map_err(|e| e.to_string())?;
    if answer.status != 200 {
        let said: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        let why = said["error"]["message"]
            .as_str()
            .or(said["error"].as_str())
            .unwrap_or("it gave no reason");
        return Err(format!("it answered {}: {why}", answer.status));
    }
    // Ollama may serve less than it was asked for, so it is asked again what it serves.
    let mut roomy = Listed {
        id: named,
        context_limit: None,
        whole_window: None,
        ..listed.clone()
    };
    if listed.server == Some(CompatibleServer::Ollama) {
        served_window(transport, endpoint, credential, reach, true, &mut roomy).await;
    } else {
        roomy.context_limit = Some(tokens);
    }
    match roomy.context_limit {
        Some(served) if served >= tokens => {
            roomy.whole_window = listed.whole_window.filter(|whole| *whole > served);
            *listed = roomy;
            Ok(())
        }
        Some(served) => Err(format!("it reads {served} tokens of it all the same")),
        None => Err("it does not say how much of it it reads".to_owned()),
    }
}

/// The window Ollama serves `model` now, by its `/api/ps`; nothing where it is not loaded.
fn ollama_serves(body: &[u8], model: &str) -> Option<u64> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let named = |one: &Value| {
        ["model", "name"].iter().any(|key| {
            one[*key]
                .as_str()
                .is_some_and(|name| name == model || name.strip_suffix(":latest") == Some(model))
        })
    };
    value["models"].as_array()?.iter().find(|one| named(one))?["context_length"]
        .as_u64()
        .filter(|n| *n > 0)
}

/// How long a server is given to load a model into memory.
const LOADING: Duration = Duration::from_secs(300);

/// Ask Ollama at `endpoint` how much of `listed` it reads at once, and, with `load`, have it
/// load the model where it has not: it serves by the memory the machine has, which is often
/// far below what the model could read, and cuts what is past it without a word. Another
/// server's listing says so itself. What cannot be had is left as it was.
pub async fn served_window(
    transport: &dyn HttpTransport,
    endpoint: &str,
    credential: Option<&Secret>,
    reach: Reach,
    load: bool,
    listed: &mut Listed,
) {
    let Some(base) = origin(endpoint).filter(|_| listed.server == Some(CompatibleServer::Ollama))
    else {
        return;
    };
    let Ok(headers) = credential_headers(ProviderKind::OpenaiCompatible, credential) else {
        return;
    };
    let running = format!("{base}/api/ps");
    for loading in [false, true] {
        if loading && !load {
            return;
        }
        if loading {
            let mut asked = headers.clone();
            asked.push((
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ));
            let body = serde_json::json!({ "model": listed.id })
                .to_string()
                .into_bytes();
            let loaded = transport
                .post(&format!("{base}/api/generate"), asked, body, LOADING, reach)
                .await;
            if !loaded.is_ok_and(|answer| answer.status == 200) {
                return;
            }
        }
        let Ok(answer) = transport
            .get_limited(
                &running,
                headers.clone(),
                DISCOVERY_TIMEOUT,
                reach,
                MAX_DISCOVERY_BYTES,
            )
            .await
        else {
            return;
        };
        if let Some(served) = ollama_serves(&answer.body, &listed.id) {
            listed.served_at(served);
            return;
        }
    }
}

/// A model its provider is taking out of service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leaving {
    /// On the day given, `YYYY-MM-DD`, or on one not said.
    Soon(Option<String>),
    /// It is out of service.
    Gone,
}

impl Leaving {
    /// What is said of a model that is leaving so.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Soon(Some(day)) => format!("its provider ends it on {day}"),
            Self::Soon(None) => "its provider is ending it, and has not said when".to_owned(),
            Self::Gone => "its provider has ended it".to_owned(),
        }
    }

    /// What `entry` of `provider`'s listing says of it.
    fn of(provider: ProviderKind, entry: &Value) -> Option<Self> {
        let day = |key: &str| {
            let at = entry[key].as_str()?.get(..10)?;
            (at.bytes().all(|b| b.is_ascii_digit() || b == b'-')).then(|| at.to_owned())
        };
        match provider {
            ProviderKind::Anthropic => match entry["lifecycle"].as_str() {
                Some("deprecated") => Some(Self::Soon(day("retires_at"))),
                Some("retired") => Some(Self::Gone),
                _ => None,
            },
            ProviderKind::Openai => Some(Self::Soon(Some(day("shutdown_date")?))),
            _ => None,
        }
    }
}

/// What `entry` of Anthropic's listing says its model takes, and whether it constrains
/// output to a schema.
fn abilities(entry: &Value) -> (Option<Vec<Modality>>, Option<bool>) {
    let all = &entry["capabilities"];
    let able = |ability: &str| all[ability]["supported"].as_bool();
    let modalities = able("image_input").map(|sees| {
        [
            (Modality::Text, true),
            (Modality::Image, sees),
            (Modality::Document, able("pdf_input") == Some(true)),
        ]
        .into_iter()
        .filter_map(|(modality, taken)| taken.then_some(modality))
        .collect()
    });
    (modalities, able("structured_outputs"))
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
    /// The cloud it is at lists no models.
    #[error("the cloud it is at lists no models")]
    ListsNone,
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
        let (modalities, structured_output) = match provider {
            ProviderKind::Anthropic => abilities(entry),
            _ => (None, None),
        };
        out.models.push(Listed {
            id: id.to_owned(),
            display_name,
            context_limit,
            output_limit,
            modalities,
            structured_output,
            leaving: Leaving::of(provider, entry),
            ..Listed::default()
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

/// Where a listing is asked, as a deployment there is reached but for its credential.
#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    /// Whose listing it is.
    pub provider: ProviderKind,
    /// The endpoint its deployments call.
    pub endpoint: &'a str,
    /// Where a connection may go.
    pub reach: Reach,
    /// The workspace calls there are made in, where the place asks one.
    pub workspace: Option<&'a str>,
    /// What every request there carries besides, by name.
    pub beside: Option<&'a std::collections::BTreeMap<String, String>>,
}

impl Place<'_> {
    /// Its headers, as a request carries them.
    fn headers(&self) -> Vec<(HeaderName, HeaderValue)> {
        self.beside.map(crate::access::beside).unwrap_or_default()
    }
}

/// Ask a place what it serves, with the key `credential` where it needs one: its listing, and
/// for a compatible server whose listing says which it is, the window it serves. At a cloud a
/// key is sent as a deployment's there is ([`list_by`]).
///
/// # Errors
///
/// Returns [`DiscoveryError`] when the listing cannot be had. A window the
/// server's own page cannot give is left absent, not an error.
pub async fn list(
    transport: &dyn HttpTransport,
    place: &Place<'_>,
    credential: Option<&Secret>,
) -> Result<Listing, DiscoveryError> {
    let Place {
        provider,
        endpoint,
        reach,
        ..
    } = *place;
    if crate::places::cloud(endpoint).is_some() {
        let access = credential.map_or_else(crate::access::Access::nobody, |key| {
            crate::access::Access::given(Secret::new(key.expose_to_send().to_owned()))
        });
        return list_by(transport, place, &access).await;
    }
    let url = models_url(provider, endpoint)?;
    let mut headers = credential_headers(provider, credential)?;
    headers.extend(place.headers());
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
    let get = async |url: String| {
        transport
            .get_limited(
                &url,
                headers.clone(),
                DISCOVERY_TIMEOUT,
                reach,
                MAX_DISCOVERY_BYTES,
            )
            .await
            .ok()
            .filter(|answer| answer.status == 200)
            .map(|answer| answer.body)
    };
    // LM Studio's list says nothing of whose it is, so it is asked for its own page, and only
    // where the endpoint is on this machine or its network: no stranger's server is.
    let near = matches!(reach, Reach::ThisNetwork { .. }) || crate::http::is_this_machine(&base);
    if provider == ProviderKind::OpenaiCompatible
        && listing.server.is_none()
        && near
        && let Some(own) = get(format!("{base}/api/v1/models")).await
        && let Ok(own) = serde_json::from_slice::<Value>(&own)
        && let Some(entries) = own["models"].as_array()
    {
        for model in &mut listing.models {
            let entry = entries
                .iter()
                .find(|entry| entry["key"].as_str() == Some(model.id.as_str()));
            if let Some(entry) = entry {
                model.shown_by_lm_studio(entry);
                listing.server = Some(CompatibleServer::LmStudio);
            }
        }
    }
    match listing.server {
        Some(CompatibleServer::LlamaCpp) => {
            // One that serves several is asked of each by name, without loading it.
            let several = listing.models.len() > 1;
            for model in &mut listing.models {
                let url = if several {
                    format!("{base}/props?model={}&autoload=false", encoded(&model.id))
                } else {
                    format!("{base}/props")
                };
                if let Some(props) = get(url).await {
                    model.shown_by_llama_cpp(&props);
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
                {
                    model.shown_by_ollama(&answer.body);
                }
            }
        }
        Some(CompatibleServer::Vllm | CompatibleServer::LmStudio) | None => {}
    }
    for model in &mut listing.models {
        model.server = listing.server;
    }
    Ok(listing)
}

/// The most pages of Amazon's list that are read.
const MOST_PAGES: usize = 10;

/// The names of `maker`'s models Amazon's newer endpoint in `region` lists as those it serves:
/// none where it says nothing of them, since its page promises the list for some makers alone.
async fn listed_by_amazons_newer(
    ask: impl AsyncFn(&str, Vec<(HeaderName, HeaderValue)>) -> Result<Vec<u8>, DiscoveryError>,
    region: &str,
    maker: &str,
) -> Vec<Listed> {
    let url = format!("https://bedrock-mantle.{region}.api.aws/v1/models");
    let Ok(body) = ask(&url, Vec::new()).await else {
        return Vec::new();
    };
    parse_listing(ProviderKind::Openai, &body).map_or_else(
        |_| Vec::new(),
        |mut listing| {
            listing.models.retain(|model| model.id.starts_with(maker));
            listing.models
        },
    )
}

/// What a place serves, asked as a deployment there is reached, by `access`: its own listing
/// where it has one, and at Amazon the names Amazon lists of the provider's models, less those
/// it is known not to serve there.
///
/// # Errors
///
/// Returns [`DiscoveryError`] when it cannot be had, a place that lists none among them.
pub async fn list_by(
    transport: &dyn HttpTransport,
    place: &Place<'_>,
    access: &crate::access::Access,
) -> Result<Listing, DiscoveryError> {
    use crate::access::KeyIn;
    use crate::places::{ClaudeAt, Cloud, cloud, known_elsewhere, own_name};
    let Place {
        provider, endpoint, ..
    } = *place;
    let at = ClaudeAt::of(endpoint);
    let amazon = match cloud(endpoint) {
        Some(Cloud::Amazon(scope)) if scope.service != "aws-external-anthropic" => Some(scope),
        _ => None,
    };
    let key_in = if provider == ProviderKind::Anthropic && amazon.is_none() && !at.key_is_a_bearer()
    {
        KeyIn::Header("x-api-key")
    } else {
        KeyIn::Bearer
    };
    let ask = async |url: &str, headers: Vec<(HeaderName, HeaderValue)>| {
        let response = access
            .get(transport, url, headers, place.reach, key_in)
            .await
            .map_err(|error| DiscoveryError::Transport {
                url: url.to_owned(),
                detail: error.message,
            })?;
        if response.status == 200 {
            Ok(response.body)
        } else {
            Err(DiscoveryError::Refused {
                url: url.to_owned(),
                status: response.status,
            })
        }
    };
    if let Some(scope) = amazon {
        let maker = match provider {
            ProviderKind::Anthropic => "anthropic.",
            _ => "openai.",
        };
        let newer = scope.service == "bedrock-mantle";
        if newer {
            let models = listed_by_amazons_newer(ask, &scope.region, maker).await;
            if !models.is_empty() {
                return Ok(Listing {
                    models,
                    ..Listing::default()
                });
            }
        }
        let base = format!(
            "https://bedrock.{}.amazonaws.com/inference-profiles?maxResults=1000",
            scope.region
        );
        let (mut listing, mut url) = (Listing::default(), base.clone());
        for _ in 0..MOST_PAGES {
            let body = ask(&url, Vec::new()).await?;
            let page: Value =
                serde_json::from_slice(&body).map_err(|e| DiscoveryError::Malformed {
                    url: url.clone(),
                    detail: e.to_string(),
                })?;
            let names = page["inferenceProfileSummaries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|one| one["inferenceProfileId"].as_str());
            for name in names {
                let Some(at_maker) = name.find(maker) else {
                    continue;
                };
                // Its newer endpoint takes the name without the geography.
                let id = if newer { &name[at_maker..] } else { name };
                if !known_elsewhere(provider, endpoint, &own_name(provider, id))
                    && listing.models.iter().all(|known| known.id != id)
                {
                    listing.models.push(Listed {
                        id: id.to_owned(),
                        ..Listed::default()
                    });
                }
            }
            match page["nextToken"].as_str() {
                Some(next) if listing.models.len() < MAX_LISTED => {
                    url = format!("{base}&nextToken={}", encoded(next));
                }
                _ => break,
            }
        }
        return Ok(listing);
    }
    let lists = match provider {
        ProviderKind::Anthropic => at.lists(),
        _ => cloud(endpoint).is_none(),
    };
    if !lists {
        return Err(DiscoveryError::ListsNone);
    }
    let url = models_url(provider, endpoint)?;
    let mut headers = credential_headers(provider, None)?;
    if let Some(workspace) = place
        .workspace
        .and_then(|id| HeaderValue::from_str(id).ok())
    {
        headers.push((HeaderName::from_static("anthropic-workspace-id"), workspace));
    }
    headers.extend(place.headers());
    let body = ask(&url, headers).await?;
    parse_listing(provider, &body).map_err(|detail| DiscoveryError::Malformed { url, detail })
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
    /// Whether its provider is taking it out of service.
    pub leaving: Option<Leaving>,
    /// The levels it reasons at, where reported.
    pub reasoning: Option<Vec<ReasoningIntensity>>,
    /// What it could read, where its server serves it less, and which server that is.
    pub served_less: Option<(u64, CompatibleServer)>,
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
    // Its maker's name for it, whatever a cloud calls it.
    let own = crate::places::own_name(provider, provider_model);
    let (family, version) = known.map_or_else(
        || family_and_version(&own),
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
    let modalities = listed.and_then(|l| l.modalities.clone());
    let structured_output = listed.and_then(|l| l.structured_output);
    if modalities.is_some() {
        reported.push("modalities");
    }
    if structured_output.is_some() {
        reported.push("structured_output");
    }
    let tools = listed.and_then(|l| l.tools);
    if tools.is_some() {
        reported.push("tools");
    }
    let reasoning = listed.and_then(|l| l.reasoning.clone());
    if reasoning.is_some() {
        reported.push("reasoning");
    }
    Draft {
        name: configured_name(&own),
        provider_model: provider_model.to_owned(),
        family,
        version,
        context_limit,
        output_limit,
        modalities: modalities.or_else(|| known.map(|k| k.modalities.clone())),
        tools: tools.or_else(|| known.and_then(|k| k.tools)),
        structured_output: structured_output.or_else(|| known.and_then(|k| k.structured_output)),
        image_long_edge: known.and_then(|k| k.image_long_edge),
        pricing: known.and_then(|k| k.pricing.clone()),
        catalog: known.map(|k| CatalogNote {
            checked: k.checked.clone(),
            documentation: k.documentation.clone(),
            stale: k.stale(now),
        }),
        reported,
        leaving: listed.and_then(|l| l.leaving.clone()),
        reasoning,
        served_less: listed
            .filter(|l| l.context_limit.is_some_and(|served| served < ROOM))
            .and_then(|l| Some((l.whole_window?, l.server?))),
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
        if let Some(leaving) = &self.leaving {
            out.push(format!("{}: choose another where you can", leaving.said()));
        }
        if let Some((whole, server)) = self.served_less {
            out.push(format!(
                "its server reads {} tokens of it at once, of the {whole} it could: an agent's \
                 work wants 64000 or more; {}, then run this again",
                self.context_limit.unwrap_or_default(),
                server.to_read_more()
            ));
        }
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
        if let Some(levels) = &self.reasoning {
            let names: Vec<String> = levels
                .iter()
                .filter_map(|level| serde_json::to_value(level).ok())
                .filter_map(|v| v.as_str().map(quoted))
                .collect();
            out.push_str(&format!("reasoning = [{}]\n", names.join(", ")));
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

    // What a provider's list says a model takes comes before the catalog, and one it is
    // taking out of service is said to be.
    #[test]
    fn what_a_listing_says_a_model_takes_and_that_it_is_leaving_is_read() {
        let yes = serde_json::json!({ "supported": true });
        let no = serde_json::json!({ "supported": false });
        let body = serde_json::json!({ "data": [
            { "id": "claude-opus-5-5", "max_input_tokens": 1_000_000, "max_tokens": 128_000,
              "lifecycle": "active",
              "capabilities": { "image_input": yes, "pdf_input": no, "structured_outputs": yes } },
            { "id": "claude-old", "lifecycle": "deprecated",
              "retires_at": "2027-02-01T00:00:00Z" },
            { "id": "claude-older", "lifecycle": "retired" },
        ]})
        .to_string();
        let listing = parse_listing(ProviderKind::Anthropic, body.as_bytes()).unwrap();
        let [opus, old, older] = listing.models.as_slice() else {
            panic!("{listing:?}");
        };
        let drafted = draft(ProviderKind::Anthropic, &opus.id, Some(opus), now());
        assert_eq!(
            drafted.modalities,
            Some(vec![Modality::Text, Modality::Image]),
            "as reported, and not as catalogued"
        );
        assert_eq!(drafted.structured_output, Some(true));
        assert_eq!(
            (&opus.leaving, &opus.modalities),
            (&None, &drafted.modalities)
        );
        assert_eq!(old.leaving, Some(Leaving::Soon(Some("2027-02-01".into()))));
        assert_eq!(older.leaving, Some(Leaving::Gone));
        let said = draft(ProviderKind::Anthropic, &old.id, Some(old), now()).notes();
        assert!(said[0].contains("ends it on 2027-02-01"), "{said:?}");
        let body = br#"{"data":[{"id":"gpt-x","shutdown_date":"2027-03-01"},
                                {"id":"gpt-y","shutdown_date":null}]}"#;
        let listing = parse_listing(ProviderKind::Openai, body).unwrap();
        assert_eq!(
            listing.models[0].leaving,
            Some(Leaving::Soon(Some("2027-03-01".into())))
        );
        assert_eq!(listing.models[1].leaving, None);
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
            ..Listed::default()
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
            ..Listed::default()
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

    /// `endpoint` of `provider`'s, with nothing more said of it.
    const fn place(provider: ProviderKind, endpoint: &str, reach: Reach) -> Place<'_> {
        Place {
            provider,
            endpoint,
            reach,
            workspace: None,
            beside: None,
        }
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

    async fn listed_at(answers: &Answers, endpoint: &str) -> Listing {
        list(
            answers,
            &place(ProviderKind::OpenaiCompatible, endpoint, Reach::Anywhere),
            None,
        )
        .await
        .unwrap()
    }

    // What a person's own server says its model takes, calls and reasons at is drafted, each
    // in its own words, and marked as reported.
    #[tokio::test]
    async fn what_a_persons_server_says_of_its_models_is_drafted() {
        use ReasoningIntensity as R;
        let base = "http://127.0.0.1:9/v1/chat/completions";
        let mut ollama = Answers::default();
        ollama.by_path.extend([
            (
                "/v1/models",
                r#"{"data":[{"id":"gemma","owned_by":"library"}]}"#,
            ),
            (
                "/api/show",
                r#"{"capabilities":["completion","vision","tools","thinking"],
                    "thinking":{"values":[false,true],"default":true},
                    "model_info":{"gemma.context_length":131072}}"#,
            ),
            (
                "/api/ps",
                r#"{"models":[{"name":"gemma:latest","context_length":4096}]}"#,
            ),
        ]);
        let mut gemma = listed_at(&ollama, base).await.models.remove(0);
        served_window(&ollama, base, None, Reach::Anywhere, false, &mut gemma).await;
        let drafted = draft(ProviderKind::OpenaiCompatible, "gemma", Some(&gemma), now());
        assert_eq!(
            drafted.context_limit,
            Some(4096),
            "as served, not as it could"
        );
        assert_eq!(drafted.tools, Some(true));
        assert_eq!(
            drafted.modalities,
            Some(vec![Modality::Text, Modality::Image])
        );
        assert_eq!(drafted.reasoning, Some(vec![R::Off, R::Medium]));
        let text = drafted.to_toml();
        assert!(text.contains("of the 131072 it could"), "{text}");
        assert!(text.contains("OLLAMA_CONTEXT_LENGTH"), "{text}");
        assert!(text.contains("reasoning = [\"OFF\", \"MEDIUM\"]"), "{text}");
        assert!(
            !ollama
                .asked()
                .iter()
                .any(|url| url.ends_with("/api/generate"))
        );

        // It is asked for more room by a model made from this one, and taken at its word only
        // once it serves it.
        ollama
            .by_path
            .insert("/api/create", r#"{"status":"success"}"#);
        let wanting = gemma.clone();
        let refused = make_room(&ollama, base, None, Reach::Anywhere, ROOM, &mut gemma)
            .await
            .unwrap_err();
        assert!(refused.contains("does not say"), "{refused}");
        assert_eq!(gemma, wanting);
        ollama.by_path.insert(
            "/api/ps",
            r#"{"models":[{"name":"gemma:oath-64000","context_length":64000}]}"#,
        );
        make_room(&ollama, base, None, Reach::Anywhere, ROOM, &mut gemma)
            .await
            .unwrap();
        assert_eq!(gemma.id, "gemma:oath-64000");
        assert_eq!(gemma.context_limit, Some(ROOM));

        let mut studio = Answers::default();
        studio.by_path.extend([
            ("/v1/models", r#"{"data":[{"id":"qwen/qwen3"}]}"#),
            (
                "/api/v1/models",
                r#"{"models":[{"key":"qwen/qwen3","max_context_length":262144,
                    "capabilities":{"vision":false,"trained_for_tool_use":true,
                        "reasoning":{"allowed_options":["off","low","high"],"default":"low"}},
                    "loaded_instances":[{"id":"a","config":{"context_length":16384}}]}]}"#,
            ),
        ]);
        let listing = listed_at(&studio, base).await;
        assert_eq!(listing.server, Some(CompatibleServer::LmStudio));
        let qwen = &listing.models[0];
        assert_eq!(
            (qwen.context_limit, qwen.whole_window),
            (Some(16_384), Some(262_144))
        );
        assert_eq!(qwen.reasoning, Some(vec![R::Off, R::Low, R::High]));
        assert_eq!(
            (qwen.tools, &qwen.modalities),
            (Some(true), &Some(vec![Modality::Text]))
        );

        let mut llama = Answers::default();
        llama.by_path.extend([
            (
                "/v1/models",
                r#"{"data":[{"id":"a b","owned_by":"llamacpp"},{"id":"c","owned_by":"llamacpp"}]}"#,
            ),
            (
                "/props?model=a%20b&autoload=false",
                r#"{"default_generation_settings":{"n_ctx":32768},
                    "modalities":{"vision":true,"audio":true},
                    "chat_template_caps":{"supports_tools":true,
                        "reasoning_effort_levels":["none","low","max"]}}"#,
            ),
        ]);
        let listing = listed_at(&llama, base).await;
        let first = &listing.models[0];
        assert_eq!(first.context_limit, Some(32_768));
        assert_eq!(first.reasoning, Some(vec![R::Off, R::Low, R::Max]));
        assert_eq!(
            first.modalities,
            Some(vec![Modality::Text, Modality::Image, Modality::Audio])
        );
        assert_eq!(
            listing.models[1].context_limit, None,
            "it said nothing of that one"
        );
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
            &place(ProviderKind::OpenaiCompatible, base, Reach::Anywhere),
            None,
        )
        .await
        .unwrap();
        assert_eq!(listing.models[0].context_limit, None);
        assert_eq!(
            answers.asked(),
            [format!("{base}/v1/models"), format!("{base}/api/v1/models")],
            "its own page, on this machine alone"
        );
        let far = Answers {
            by_path: answers.by_path.clone(),
            ..Answers::default()
        };
        let listing = list(
            &far,
            &place(
                ProviderKind::OpenaiCompatible,
                "https://models.example",
                Reach::Anywhere,
            ),
            None,
        )
        .await
        .unwrap();
        assert_eq!(listing.server, None);
        assert_eq!(far.asked(), ["https://models.example/v1/models"]);

        let mut answers = Answers::default();
        answers.by_path.insert(
            "/v1/models",
            r#"{"data":[{"id":"m","owned_by":"llamacpp"}]}"#,
        );
        answers.by_path.insert("/props", r#"{"n_ctx":4096}"#);
        let listing = list(
            &answers,
            &place(ProviderKind::OpenaiCompatible, base, Reach::Anywhere),
            None,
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
            &place(ProviderKind::OpenaiCompatible, base, Reach::Anywhere),
            None,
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
            &place(
                ProviderKind::Anthropic,
                "https://api.anthropic.com/v1/messages",
                Reach::Anywhere,
            ),
            Some(&key),
        )
        .await
        .unwrap();
        let asked = answers.asked.lock().unwrap().clone();
        assert_eq!(asked[0].0, "https://api.anthropic.com/v1/models");
        assert!(asked[0].1.contains(&"x-api-key".to_owned()), "{asked:?}");
        assert!(!asked[0].0.contains("sk-ant"));
        let refused = list(
            &Answers::default(),
            &place(ProviderKind::Openai, base, Reach::Anywhere),
            None,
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

    const PROFILES: &str = r#"{"inferenceProfileSummaries": [
        {"inferenceProfileId": "global.anthropic.claude-opus-5-6"},
        {"inferenceProfileId": "us.anthropic.claude-opus-5-5"},
        {"inferenceProfileId": "global.anthropic.claude-opus-5-5"},
        {"inferenceProfileId": "us.openai.gpt-6.2-sol"},
        {"inferenceProfileId": "us-gov.openai.gpt-oss-120b-1:0"}]}"#;

    fn ids(listing: &Listing) -> Vec<&str> {
        listing.models.iter().map(|m| m.id.as_str()).collect()
    }

    // At Amazon a key is sent to Amazon's list as a deployment sends it there, and what the
    // endpoint asked of does not serve is not offered for it.
    #[tokio::test]
    async fn a_key_at_amazon_lists_what_the_endpoint_serves() {
        const RUNTIME: &str = "https://bedrock-runtime.us-east-1.amazonaws.com";
        const NEWER: &str = "https://bedrock-mantle.us-east-1.api.aws";
        let page = "/inference-profiles?maxResults=1000";
        let key = Secret::new("a-key".to_owned());
        let listed = async |answers: &Answers, provider, endpoint: String| {
            list(
                answers,
                &place(provider, &endpoint, Reach::Anywhere),
                Some(&key),
            )
            .await
            .unwrap()
        };
        let answers = Answers {
            by_path: [(page, PROFILES)].into(),
            ..Answers::default()
        };
        let runtime = listed(
            &answers,
            ProviderKind::Anthropic,
            format!("{RUNTIME}/model"),
        )
        .await;
        assert_eq!(
            ids(&runtime),
            [
                "global.anthropic.claude-opus-5-6",
                "us.anthropic.claude-opus-5-5",
                "global.anthropic.claude-opus-5-5"
            ]
        );
        assert!(
            answers.asked.lock().unwrap()[0]
                .1
                .contains(&"authorization".to_owned())
        );
        let openai = format!("{RUNTIME}/openai/v1/responses");
        let openai = listed(&answers, ProviderKind::Openai, openai).await;
        assert_eq!(ids(&openai), ["us.openai.gpt-6.2-sol"]);
        // The newer endpoint says nothing here of Claude, so the names Amazon lists are taken,
        // less those it serves at the other alone.
        let newer = format!("{NEWER}/anthropic/v1/messages");
        let claude = listed(&answers, ProviderKind::Anthropic, newer.clone()).await;
        assert_eq!(ids(&claude), ["anthropic.claude-opus-5-5"]);
        // Where it lists them itself, that is what it serves.
        let own = r#"{"data": [{"id": "anthropic.claude-opus-6"}, {"id": "openai.gpt-oss-120b"}]}"#;
        let answers = Answers {
            by_path: [(page, PROFILES), ("/v1/models", own)].into(),
            ..Answers::default()
        };
        let claude = listed(&answers, ProviderKind::Anthropic, newer).await;
        assert_eq!(ids(&claude), ["anthropic.claude-opus-6"]);
    }

    // Anthropic's own service at another's address is asked with its key in its own header, in
    // its workspace, and with what its deployment's requests carry; a cloud that lists nothing
    // is not asked.
    #[tokio::test]
    async fn a_place_is_asked_as_its_deployments_are_or_not_at_all() {
        let answers = Answers {
            by_path: [("/v1/models", r#"{"data": [{"id": "claude-opus-5-6"}]}"#)].into(),
            ..Answers::default()
        };
        let key = Secret::new("a-key".to_owned());
        let beside = [("x-team".to_owned(), "one".to_owned())].into();
        let at = Place {
            workspace: Some("wrkspc_1"),
            beside: Some(&beside),
            ..place(
                ProviderKind::Anthropic,
                "https://aws-external-anthropic.us-east-1.api.aws/v1/messages",
                Reach::Anywhere,
            )
        };
        let listing = list(&answers, &at, Some(&key)).await.unwrap();
        assert_eq!(ids(&listing), ["claude-opus-5-6"]);
        let gateway = Place {
            workspace: None,
            endpoint: "https://gateway.example/v1/messages",
            ..at
        };
        list(&answers, &gateway, Some(&key)).await.unwrap();
        for (_, carried) in answers.asked.lock().unwrap().iter() {
            for name in ["x-api-key", "x-team"] {
                assert!(carried.contains(&name.to_owned()), "{carried:?}");
            }
        }
        let asked = answers.asked.lock().unwrap().len();
        assert_eq!(asked, 2);
        let foundry = "https://mine.services.ai.azure.com/anthropic/v1/messages";
        let foundry = place(ProviderKind::Anthropic, foundry, Reach::Anywhere);
        let refused = list(&answers, &foundry, Some(&key)).await.unwrap_err();
        assert_eq!(refused, DiscoveryError::ListsNone);
        assert_eq!(answers.asked.lock().unwrap().len(), asked);
    }
}

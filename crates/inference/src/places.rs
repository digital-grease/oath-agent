//! Where a deployment's calls go, read from its endpoint alone.
//!
//! The same model is served by its maker and by three clouds, each at an address of its own,
//! and each asks something a little different of a call: how it proves who it is, where the
//! model's name goes, what its answer is wrapped in. A deployment says none of that. Its
//! `endpoint` does, and this is the one place it is read.
//!
//! An address is judged whole, label by label: only a host Google, Amazon or Microsoft serves
//! models at is theirs, on the default port and with no user named in it. What is sent to a
//! cloud by a credential of that cloud's is sent to such a host and to nothing that merely
//! ends as one does.

use oath_core::inference::ProviderKind;

use crate::aws::{Scope, encoded};

/// Whose cloud an endpoint is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cloud {
    /// Amazon's, and what a request to it is signed for.
    Amazon(Scope),
    /// Google's.
    Google,
    /// Microsoft's.
    Azure,
}

/// `endpoint`'s host, lower case, and its path: nothing for one that is not HTTPS on the
/// default port, or that names a user.
fn parts(endpoint: &str) -> Option<(String, &str)> {
    let rest = endpoint.strip_prefix("https://")?;
    let at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(at);
    let host = host.strip_suffix(":443").unwrap_or(host);
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.');
    (!host.is_empty() && host.chars().all(plain)).then(|| (host.to_ascii_lowercase(), path))
}

/// Whether `text` is written as Amazon's regions and Google's are: `us-east-1`, `us-east5`.
fn is_region(text: &str) -> bool {
    text.len() <= 32
        && text.contains('-')
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text.ends_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Whose cloud `endpoint` is in, where it is one's that serves models.
#[must_use]
pub fn cloud(endpoint: &str) -> Option<Cloud> {
    let (host, _) = parts(endpoint)?;
    let labels: Vec<&str> = host.split('.').collect();
    let amazon = |service, region: &str| {
        is_region(region).then(|| {
            Cloud::Amazon(Scope {
                service,
                region: region.to_owned(),
            })
        })
    };
    match labels.as_slice() {
        ["bedrock-mantle", region, "api", "aws"] => amazon("bedrock-mantle", region),
        ["aws-external-anthropic", region, "api", "aws"] => {
            amazon("aws-external-anthropic", region)
        }
        [
            "bedrock-runtime" | "bedrock-runtime-fips" | "bedrock" | "bedrock-fips",
            region,
            "amazonaws",
            "com",
        ] => amazon("bedrock", region),
        ["claude", "googleapis", "com"]
        | ["aiplatform", "googleapis", "com"]
        | ["aiplatform", "us" | "eu", "rep", "googleapis", "com"] => Some(Cloud::Google),
        [first, "googleapis", "com"]
            if first.strip_suffix("-aiplatform").is_some_and(is_region) =>
        {
            Some(Cloud::Google)
        }
        [resource, "services", "ai", "azure", "com"] | [resource, "openai", "azure", "com"]
            if !resource.is_empty() =>
        {
            Some(Cloud::Azure)
        }
        _ => None,
    }
}

/// Where a Claude model is served, and what a call says differently there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaudeAt {
    /// Anthropic's own API.
    Anthropic,
    /// Anthropic's, reached and paid for through Amazon.
    AmazonByAnthropic,
    /// Amazon's, in the Messages API's own shape.
    AmazonMessages,
    /// Amazon's older endpoint: the model in the path, what a header says in the body, and
    /// Amazon's framing around the stream.
    AmazonInvoke,
    /// Anthropic's, reached and paid for through Google.
    GoogleByAnthropic,
    /// Google's: the model in the path and the version in the body.
    GoogleRun,
    /// Microsoft's Foundry.
    Foundry,
    /// Anywhere else: a gateway.
    Elsewhere,
}

/// The version a call says to Amazon's older endpoint for a model from before Anthropic's API
/// had the one this host speaks.
const INVOKE_VERSION: &str = "bedrock-2023-05-31";

impl ClaudeAt {
    /// Where `endpoint` is.
    #[must_use]
    pub fn of(endpoint: &str) -> Self {
        if endpoint == crate::anthropic::DEFAULT_ENDPOINT {
            return Self::Anthropic;
        }
        let Some((host, path)) = parts(endpoint) else {
            return Self::Elsewhere;
        };
        match cloud(endpoint) {
            Some(Cloud::Amazon(scope)) => match scope.service {
                "aws-external-anthropic" => Self::AmazonByAnthropic,
                "bedrock-mantle" => Self::AmazonMessages,
                _ if host.starts_with("bedrock-runtime") && path == "/model" => Self::AmazonInvoke,
                _ => Self::Elsewhere,
            },
            Some(Cloud::Google) if host.starts_with("claude.") => Self::GoogleByAnthropic,
            Some(Cloud::Google) => Self::GoogleRun,
            Some(Cloud::Azure) => Self::Foundry,
            None => Self::Elsewhere,
        }
    }

    /// Whether what serves it is Anthropic, which knows everything this host sends.
    #[must_use]
    pub const fn is_anthropics(self) -> bool {
        matches!(
            self,
            Self::Anthropic | Self::AmazonByAnthropic | Self::GoogleByAnthropic
        )
    }

    /// Whether it lists the models it serves.
    #[must_use]
    pub const fn lists(self) -> bool {
        self.is_anthropics() || matches!(self, Self::Elsewhere)
    }

    /// Whether it runs a call where `inference_geo` says.
    #[must_use]
    pub const fn runs_where_told(self) -> bool {
        self.is_anthropics() || matches!(self, Self::Elsewhere)
    }

    /// Whether it serves a call at a faster speed where the call asks for one: Amazon has one
    /// speed, and at Microsoft the deployment that is called says it.
    #[must_use]
    pub const fn hurries(self) -> bool {
        matches!(
            self,
            Self::Anthropic | Self::GoogleByAnthropic | Self::GoogleRun | Self::Elsewhere
        )
    }

    /// Whether it searches the web for its model's answer: Amazon's own two endpoints have no
    /// search, and what a gateway has nobody here knows.
    #[must_use]
    pub const fn searches(self) -> crate::search::Searches {
        use crate::search::Searches;
        match self {
            Self::Anthropic
            | Self::AmazonByAnthropic
            | Self::GoogleByAnthropic
            | Self::GoogleRun
            | Self::Foundry => Searches::Itself,
            Self::AmazonMessages | Self::AmazonInvoke => Searches::Never,
            Self::Elsewhere => Searches::WhereNamed,
        }
    }

    /// Whether a key goes to it as a bearer, and not in Anthropic's own header.
    #[must_use]
    pub const fn key_is_a_bearer(self) -> bool {
        matches!(
            self,
            Self::AmazonInvoke | Self::GoogleByAnthropic | Self::GoogleRun
        )
    }

    /// Whether what a call is under, its version and its betas, goes in its body.
    #[must_use]
    pub const fn says_in_the_body(self) -> bool {
        matches!(self, Self::AmazonInvoke | Self::GoogleRun)
    }

    /// The most bytes a request to it may hold, where that is less than Anthropic's own.
    #[must_use]
    pub const fn most_bytes(self) -> Option<u64> {
        match self {
            Self::AmazonInvoke | Self::AmazonMessages => Some(20 * 1024 * 1024),
            Self::GoogleRun | Self::GoogleByAnthropic => Some(30 * 1024 * 1024),
            _ => None,
        }
    }

    /// Where a call for `model` goes, from the deployment's `endpoint`.
    #[must_use]
    pub fn url(self, endpoint: &str, model: &str, streamed: bool) -> String {
        match self {
            Self::AmazonInvoke => format!(
                "{endpoint}/{}/{}",
                encoded(model),
                if streamed {
                    "invoke-with-response-stream"
                } else {
                    "invoke"
                }
            ),
            Self::GoogleRun => format!(
                "{endpoint}/{}:{}",
                encoded(model).replace("%40", "@"),
                if streamed {
                    "streamRawPredict"
                } else {
                    "rawPredict"
                }
            ),
            _ => endpoint.to_owned(),
        }
    }

    /// Where a prompt for `model` is counted; nowhere where its page says none is.
    #[must_use]
    pub fn counts_at(self, endpoint: &str, model: &str) -> Option<String> {
        match self {
            Self::AmazonInvoke => before_counting_ended(model)
                .then(|| format!("{endpoint}/{}/count-tokens", encoded(model))),
            Self::GoogleRun => Some(format!("{endpoint}/count-tokens:rawPredict")),
            _ => Some(format!("{endpoint}/count_tokens")),
        }
    }

    /// `body` as this place takes it, sent under `version` and `betas`.
    pub fn wrap(self, body: &mut serde_json::Value, version: &str, betas: &[&str]) {
        if !self.says_in_the_body() {
            return;
        }
        let Some(body) = body.as_object_mut() else {
            return;
        };
        let model = body.remove("model");
        let version = if self == Self::AmazonInvoke
            && before_counting_ended(model.as_ref().and_then(|m| m.as_str()).unwrap_or(""))
        {
            INVOKE_VERSION
        } else {
            version
        };
        body.insert("anthropic_version".to_owned(), version.into());
        if self == Self::AmazonInvoke {
            // Its path says whether it is a stream.
            body.remove("stream");
            if !betas.is_empty() {
                body.insert("anthropic_beta".to_owned(), betas.into());
            }
        }
    }
}

/// Whether `model`, a cloud's name for a Claude, is 4.6 or before: the last Amazon's older
/// endpoint counts a prompt of, and the last it serves under the version before this one.
fn before_counting_ended(model: &str) -> bool {
    let own = claudes_own(model);
    let mut numbers = own
        .split('-')
        .filter_map(|part| part.parse::<u32>().ok())
        .take(2);
    matches!((numbers.next(), numbers.next()), (Some(4), Some(minor)) if minor <= 6)
}

/// Anthropic's own name for the model a cloud calls `model`: `global.anthropic.claude-opus-5-6`
/// and `claude-haiku-4-5@20251001` are `claude-opus-5-6` and `claude-haiku-4-5-20251001`. What
/// is none of these is given back as it is.
#[must_use]
pub fn claudes_own(model: &str) -> String {
    let name = model.rsplit('/').next().unwrap_or(model);
    let name = name
        .find("anthropic.claude-")
        .map_or(name, |at| &name[at + "anthropic.".len()..]);
    if !name.starts_with("claude-") {
        return model.to_owned();
    }
    let name = name.replace('@', "-");
    // `-v1:0`, `-v1`: which release of it this cloud serves.
    match name.rfind("-v") {
        Some(at)
            if name[at + 2..].starts_with(|c: char| c.is_ascii_digit())
                && name[at + 2..]
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == ':') =>
        {
            name[..at].to_owned()
        }
        _ => name,
    }
}

/// `provider`'s own name for the model a cloud that serves it calls `model`.
#[must_use]
pub fn own_name(provider: ProviderKind, model: &str) -> String {
    match provider {
        ProviderKind::Anthropic => claudes_own(model),
        ProviderKind::Openai => match model
            .rsplit('/')
            .next()
            .unwrap_or(model)
            .split_once("openai.")
        {
            Some((before, own)) if before.is_empty() || before.ends_with('.') => own.to_owned(),
            _ => model.to_owned(),
        },
        _ => model.to_owned(),
    }
}

/// What the place `endpoint` is at calls `provider`'s model `own`, where it lists none: a call
/// that may run anywhere there. Its maker's name where nothing else is known.
#[must_use]
pub fn named_there(provider: ProviderKind, endpoint: &str, own: &str) -> String {
    let maker = match provider {
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::Openai => "openai",
        _ => return own.to_owned(),
    };
    match cloud(endpoint) {
        Some(Cloud::Amazon(scope)) => match scope.service {
            "bedrock" => format!("global.{maker}.{own}"),
            "bedrock-mantle" => format!("{maker}.{own}"),
            _ => own.to_owned(),
        },
        // Google writes the date of an older one after an `@`.
        Some(Cloud::Google) if ClaudeAt::of(endpoint) == ClaudeAt::GoogleRun => {
            match own.rsplit_once('-') {
                Some((name, date))
                    if date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    format!("{name}@{date}")
                }
                _ => own.to_owned(),
            }
        }
        _ => own.to_owned(),
    }
}

/// The Claude models Amazon's newer endpoint serves, by Anthropic's names: its pages list each,
/// and send every other to its older one.
const AT_AMAZONS_NEWER: &[&str] = &[
    "claude-fable-5-1",
    "claude-fable-5",
    "claude-mythos-5",
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-opus-4-8",
    "claude-opus-4-7",
    "claude-sonnet-5-5",
    "claude-sonnet-5",
    "claude-haiku-5-5",
    "claude-haiku-4-5",
    "claude-haiku-4-5-20251001",
];

/// Whether the place `endpoint` is at is known not to serve `provider`'s model `own` by the API
/// it is asked by there.
#[must_use]
pub fn known_elsewhere(provider: ProviderKind, endpoint: &str, own: &str) -> bool {
    let Some(Cloud::Amazon(scope)) = cloud(endpoint) else {
        return false;
    };
    match (provider, scope.service) {
        (ProviderKind::Anthropic, "bedrock-mantle") => !AT_AMAZONS_NEWER.contains(&own),
        // Its older one answers these by Chat Completions alone.
        (ProviderKind::Openai, "bedrock") => own.starts_with("gpt-oss"),
        _ => false,
    }
}

/// `endpoint`, as the model a cloud calls `model` is asked there: Amazon's newer one serves
/// OpenAI's open models beside its other ones, at a path of their own.
#[must_use]
pub fn asked_at(provider: ProviderKind, endpoint: &str, model: &str) -> String {
    let open = provider == ProviderKind::Openai && own_name(provider, model).starts_with("gpt-oss");
    match endpoint.strip_suffix("/openai/v1/responses") {
        Some(host)
            if open
                && matches!(cloud(endpoint),
                            Some(Cloud::Amazon(scope)) if scope.service == "bedrock-mantle") =>
        {
            format!("{host}/v1/responses")
        }
        _ => endpoint.to_owned(),
    }
}

/// Whether Amazon or Google charges a tenth more for `model` at `endpoint`, as its maker's page
/// says each does for a call kept to a region or a geography.
#[must_use]
pub fn costs_a_tenth_more(endpoint: &str, model: &str) -> bool {
    match (cloud(endpoint), parts(endpoint)) {
        // A profile's whole address ends in its name.
        (Some(Cloud::Amazon(_)), _) => {
            ["us.", "eu.", "jp.", "au.", "us-gov."]
                .iter()
                .any(|geography| {
                    let name = model.rsplit('/').next().unwrap_or(model);
                    name.starts_with(geography)
                })
        }
        (Some(Cloud::Google), Some((host, _))) => {
            host != "aiplatform.googleapis.com" && host != "claude.googleapis.com"
        }
        _ => false,
    }
}

/// Whether `endpoint` is a cloud's written as that cloud writes it, for `claude` or another
/// maker's models.
///
/// # Errors
///
/// Says what is wrong and how it is written.
pub fn check(endpoint: &str, claude: bool) -> Result<(), String> {
    let (Some(cloud), Some((host, path))) = (cloud(endpoint), parts(endpoint)) else {
        return Ok(());
    };
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    match cloud {
        Cloud::Google => {
            let place = segments
                .iter()
                .position(|segment| *segment == "locations")
                .and_then(|at| segments.get(at + 1));
            let expected = match host.split_once('.') {
                Some(("aiplatform", rest)) => ["us", "eu"]
                    .into_iter()
                    .find(|area| rest.split('.').next() == Some(area))
                    .unwrap_or("global"),
                Some((first, _)) => first.strip_suffix("-aiplatform").unwrap_or("global"),
                None => "global",
            };
            if place != Some(&expected) {
                return Err(format!(
                    "is at {host}, which serves `locations/{expected}`, and names `locations/{}`",
                    place.copied().unwrap_or("")
                ));
            }
            let ends = if host.starts_with("claude.") {
                "/invoke/v1/messages"
            } else if claude {
                "/publishers/anthropic/models"
            } else {
                "/interactions"
            };
            if !path.ends_with(ends) {
                return Err(format!("ends in `{ends}` at {host}"));
            }
        }
        Cloud::Amazon(_) if claude => {
            let ends = match ClaudeAt::of(endpoint) {
                ClaudeAt::AmazonByAnthropic => "/v1/messages",
                ClaudeAt::AmazonMessages => "/anthropic/v1/messages",
                _ => "/model",
            };
            if path != ends {
                return Err(format!("is `https://{host}{ends}`"));
            }
        }
        Cloud::Azure if claude && path != "/anthropic/v1/messages" => {
            return Err(format!("is `https://{host}/anthropic/v1/messages`"));
        }
        Cloud::Amazon(_) | Cloud::Azure => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const VERTEX: &str = "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/anthropic/models";
    const INVOKE: &str = "https://bedrock-runtime.us-west-2.amazonaws.com/model";

    // A host that ends as a cloud's does, or carries one in it, is not that cloud's.
    #[test]
    fn a_look_alike_is_no_clouds() {
        for theirs in [
            "https://bedrock-mantle.us-east-1.api.aws/anthropic/v1/messages",
            "https://BEDROCK-runtime-fips.us-gov-west-1.amazonaws.com:443/model",
            "https://aws-external-anthropic.us-west-2.api.aws/v1/messages",
            VERTEX,
            "https://aiplatform.eu.rep.googleapis.com/v1/x",
            "https://us-east5-aiplatform.googleapis.com/v1/x",
            "https://claude.googleapis.com/v1/x",
            "https://mine.services.ai.azure.com/anthropic/v1/messages",
        ] {
            assert!(cloud(theirs).is_some(), "{theirs}");
        }
        for not in [
            "https://aiplatform.googleapis.com.evil.example/v1",
            "https://aiplatform.googleapis.com@evil.example/v1",
            "https://aiplatform.googleapis.com:8443/v1",
            "http://aiplatform.googleapis.com/v1",
            "https://storage.googleapis.com/v1",
            "https://evil-aiplatform.googleapis.com/v1",
            "https://0123456789.execute-api.us-east-1.amazonaws.com/model",
            "https://bedrock-runtime.us-east-1.amazonaws.com.evil.example/model",
            "https://bedrock-runtime.x.amazonaws.com/model",
            "https://a.bedrock-mantle.us-east-1.api.aws/anthropic/v1/messages",
            "https://services.ai.azure.com/anthropic/v1/messages",
        ] {
            assert_eq!(cloud(not), None, "{not}");
        }
    }

    #[test]
    fn a_model_is_known_by_its_makers_name_wherever_it_runs() {
        for (cloud, own) in [
            ("claude-opus-5-6", "claude-opus-5-6"),
            ("anthropic.claude-opus-5-5", "claude-opus-5-5"),
            ("global.anthropic.claude-opus-5-6", "claude-opus-5-6"),
            (
                "us.anthropic.claude-haiku-4-5-20251001-v1:0",
                "claude-haiku-4-5-20251001",
            ),
            ("eu.anthropic.claude-opus-4-6-v1", "claude-opus-4-6"),
            ("claude-haiku-4-5@20251001", "claude-haiku-4-5-20251001"),
            (
                "arn:aws:bedrock:us-east-1:1234:inference-profile/us.anthropic.claude-sonnet-5-5",
                "claude-sonnet-5-5",
            ),
            ("my-claude-deployment", "my-claude-deployment"),
            ("claude-vision", "claude-vision"),
        ] {
            assert_eq!(claudes_own(cloud), own);
        }
        let there = |endpoint, own| named_there(ProviderKind::Anthropic, endpoint, own);
        assert_eq!(
            there(INVOKE, "claude-opus-5-6"),
            "global.anthropic.claude-opus-5-6"
        );
        assert_eq!(
            there(VERTEX, "claude-haiku-4-5-20251001"),
            "claude-haiku-4-5@20251001"
        );
        assert_eq!(
            there("https://gateway.example/v1/messages", "claude-x"),
            "claude-x"
        );
        assert!(costs_a_tenth_more(INVOKE, "us.anthropic.claude-opus-5-6"));
        assert!(!costs_a_tenth_more(
            INVOKE,
            "global.anthropic.claude-opus-5-6"
        ));
        assert!(costs_a_tenth_more(
            INVOKE,
            "arn:aws:bedrock:us-east-1:1234:inference-profile/us.anthropic.claude-sonnet-5-5"
        ));
        assert!(!costs_a_tenth_more(VERTEX, "claude-opus-5-6"));
    }

    // What a cloud's page serves elsewhere is not offered there, and a model with a path of its
    // own is asked at it.
    #[test]
    fn a_place_offers_what_it_serves_where_it_serves_it() {
        const NEWER: &str = "https://bedrock-mantle.us-east-1.api.aws";
        let messages = format!("{NEWER}/anthropic/v1/messages");
        let claude = |endpoint, own| known_elsewhere(ProviderKind::Anthropic, endpoint, own);
        assert!(claude(&messages, "claude-opus-5-6"));
        assert!(claude(&messages, "claude-fable-5-2"));
        assert!(!claude(&messages, "claude-opus-5-5"));
        assert!(!claude(INVOKE, "claude-opus-5-6"));
        assert!(!claude(
            "https://gateway.example/v1/messages",
            "claude-opus-5-6"
        ));
        let responses = format!("{NEWER}/openai/v1/responses");
        let runtime = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/responses";
        assert!(known_elsewhere(
            ProviderKind::Openai,
            runtime,
            "gpt-oss-120b"
        ));
        let asked = |endpoint, model| asked_at(ProviderKind::Openai, endpoint, model);
        assert_eq!(
            asked(&responses, "openai.gpt-oss-120b"),
            format!("{NEWER}/v1/responses")
        );
        assert_eq!(asked(&responses, "openai.gpt-6.2-sol"), responses);
        assert_eq!(asked(runtime, "global.openai.gpt-6.2-sol"), runtime);
    }

    #[test]
    fn a_setting_is_taken_only_where_its_place_applies_it() {
        let foundry = ClaudeAt::of("https://mine.services.ai.azure.com/anthropic/v1/messages");
        assert_eq!(foundry, ClaudeAt::Foundry);
        assert!(!foundry.runs_where_told());
        assert!(!foundry.hurries());
        assert!(!ClaudeAt::of(INVOKE).hurries());
        assert!(ClaudeAt::of(VERTEX).hurries());
        assert!(ClaudeAt::GoogleByAnthropic.runs_where_told());
    }

    // What a call says in its path and its body is what each cloud's page asks for.
    #[test]
    fn a_call_is_said_as_the_place_it_goes_to_takes_it() {
        let at = ClaudeAt::of(INVOKE);
        assert_eq!(at, ClaudeAt::AmazonInvoke);
        let model = "us.anthropic.claude-haiku-4-5-20251001-v1:0";
        assert_eq!(
            at.url(INVOKE, model, true),
            format!(
                "{INVOKE}/us.anthropic.claude-haiku-4-5-20251001-v1%3A0/\
                 invoke-with-response-stream"
            )
        );
        let mut body = json!({ "model": model, "stream": true, "max_tokens": 1 });
        at.wrap(&mut body, "2026-10-21", &["one"]);
        assert_eq!(
            body,
            json!({ "max_tokens": 1, "anthropic_version": "bedrock-2023-05-31",
                    "anthropic_beta": ["one"] })
        );
        let mut body = json!({ "model": "global.anthropic.claude-opus-5-6", "max_tokens": 1 });
        at.wrap(&mut body, "2026-10-21", &[]);
        assert_eq!(
            body,
            json!({ "max_tokens": 1, "anthropic_version": "2026-10-21" })
        );
        assert!(at.counts_at(INVOKE, model).is_some());
        assert_eq!(
            at.counts_at(INVOKE, "global.anthropic.claude-opus-5-6"),
            None
        );

        let at = ClaudeAt::of(VERTEX);
        assert_eq!(at, ClaudeAt::GoogleRun);
        assert_eq!(
            at.url(VERTEX, "claude-haiku-4-5@20251001", true),
            format!("{VERTEX}/claude-haiku-4-5@20251001:streamRawPredict")
        );
        let mut body = json!({ "model": "claude-opus-5-6", "stream": true });
        at.wrap(&mut body, "2026-10-21", &["one"]);
        assert_eq!(
            body,
            json!({ "stream": true, "anthropic_version": "2026-10-21" })
        );

        let own = crate::anthropic::DEFAULT_ENDPOINT;
        let mut body = json!({ "model": "claude-opus-5-6" });
        ClaudeAt::of(own).wrap(&mut body, "2026-10-21", &["one"]);
        assert_eq!(body, json!({ "model": "claude-opus-5-6" }));
        assert_eq!(ClaudeAt::of(own).url(own, "x", true), own);
    }

    #[test]
    fn an_address_written_wrongly_is_refused_with_how_it_is_written() {
        assert!(check(VERTEX, true).is_ok());
        assert!(check(INVOKE, true).is_ok());
        assert!(check("https://gateway.example/v1/messages", true).is_ok());
        let wrong = VERTEX.replace("locations/global", "locations/us-east5");
        assert!(
            check(&wrong, true)
                .unwrap_err()
                .contains("locations/global")
        );
        let wrong = "https://bedrock-mantle.us-east-1.api.aws/v1/messages";
        assert!(
            check(wrong, true)
                .unwrap_err()
                .contains("/anthropic/v1/messages")
        );
        let gemini =
            "https://aiplatform.us.rep.googleapis.com/v1/projects/p/locations/us/interactions";
        assert!(check(gemini, false).is_ok());
        assert!(check(gemini, true).is_err());
    }
}

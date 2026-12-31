//! The suite's live subset, run only where a credential is given. Ignored by
//! default.
//!
//! Each runs the whole suite against a real deployment named by the person
//! running it, never by this file, and asserts only that the run concluded:
//! what a live model can do is the probe's to record, not this file's to
//! expect. Run with, for example,
//! `OATH_LIVE_ANTHROPIC_MODEL=<model> cargo test -p oath-contracts --test
//! live -- --ignored`, with the key in `ANTHROPIC_API_KEY`;
//! `OATH_LIVE_OPENAI_MODEL` and `OPENAI_API_KEY` for the Responses API; and
//! `OATH_LIVE_COMPATIBLE_URL` and `OATH_LIVE_COMPATIBLE_MODEL` for a
//! server speaking Chat Completions, on loopback or reached over HTTPS.

use std::sync::Arc;
use std::time::Duration;

use oath_core::ids::CredentialBindingId;
use oath_inference::anthropic::{AnthropicAdapter, AnthropicDeployment};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::contract::ProviderAdapter;
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::http::{HyperTransport, Reach};
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use oath_inference::probe;

/// One environment variable, as the key.
#[derive(Debug)]
struct EnvKey(&'static str);

impl CredentialResolver for EnvKey {
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError> {
        std::env::var(self.0)
            .map(Secret::new)
            .map_err(|_| CredentialError::NotFound {
                binding: name.to_owned(),
                sources: sources.len(),
            })
    }
}

fn required(variable: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| panic!("set {variable} to run the live suite"))
}

fn binding(provider: &str) -> CredentialBinding {
    CredentialBinding::for_provider(CredentialBindingId::generate(), provider, provider, None)
}

async fn concludes(adapter: &dyn ProviderAdapter) {
    let report = probe::run(adapter, false)
        .await
        .expect("the live run concluded");
    assert!(
        report.checks.iter().any(|c| c.name == "basic" && c.passed),
        "{:#?}",
        report.checks
    );
    assert_eq!(report.findings.len(), 3, "{:#?}", report.findings);
}

#[tokio::test]
#[ignore = "calls the live Anthropic API; run by hand with a key and a model"]
async fn live_the_suite_concludes_against_anthropic() {
    let provider = oath_core::inference::ProviderKind::Anthropic;
    let adapter = AnthropicAdapter::new(
        AnthropicDeployment {
            model: required("OATH_LIVE_ANTHROPIC_MODEL"),
            endpoint: oath_inference::anthropic::DEFAULT_ENDPOINT.into(),
            constraints: probe::probing_constraints(&oath_contracts::declared(), provider),
            binding: binding("anthropic"),
            timeout: Duration::from_secs(120),
        },
        Arc::new(EnvKey("ANTHROPIC_API_KEY")),
        Arc::new(HyperTransport::new().unwrap()),
    );
    concludes(&adapter).await;
}

#[tokio::test]
#[ignore = "calls the live OpenAI API; run by hand with a key and a model"]
async fn live_the_suite_concludes_against_openai() {
    let provider = oath_core::inference::ProviderKind::Openai;
    let adapter = OpenaiAdapter::new(
        OpenaiDeployment {
            model: required("OATH_LIVE_OPENAI_MODEL"),
            endpoint: oath_inference::openai::DEFAULT_ENDPOINT.into(),
            constraints: probe::probing_constraints(&oath_contracts::declared(), provider),
            binding: binding("openai"),
            timeout: Duration::from_secs(120),
        },
        Arc::new(EnvKey("OPENAI_API_KEY")),
        Arc::new(HyperTransport::new().unwrap()),
    );
    concludes(&adapter).await;
}

#[tokio::test]
#[ignore = "calls a live Chat Completions server; run by hand with its URL and a model"]
async fn live_the_suite_concludes_against_a_compatible_server() {
    let provider = oath_core::inference::ProviderKind::OpenaiCompatible;
    let adapter = CompatibleAdapter::new(
        CompatibleDeployment {
            model: required("OATH_LIVE_COMPATIBLE_MODEL"),
            endpoint: required("OATH_LIVE_COMPATIBLE_URL"),
            constraints: probe::probing_constraints(&oath_contracts::declared(), provider),
            binding: None,
            timeout: Duration::from_secs(300),
            reach: Reach::Anywhere,
            request: serde_json::Map::new(),
        },
        Arc::new(EnvKey("OATH_LIVE_COMPATIBLE_KEY")),
        Arc::new(HyperTransport::new().unwrap()),
    );
    concludes(&adapter).await;
}

//! A transport's failure told in its cause, as the HTTP client reports it: a
//! connection refused, a name that does not resolve, and a certificate no store
//! trusts, each still `NETWORK`, its cause first in its message; and what each
//! may have been billed, nothing where no connection was made.

use std::sync::Arc;
use std::time::Duration;

use oath_inference::http::{HttpTransport, HyperTransport, Reach, TransportError};
use oath_inference::{Billed, ErrorClass};
use tokio::io::AsyncReadExt as _;

/// A loopback port nothing listens on: bound, then given back.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// A loopback server presenting a certificate for `127.0.0.1` no store
/// trusts, accepting TLS connections until the test ends.
pub(crate) async fn untrusted_tls_server() -> u16 {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // The client refuses the certificate; the handshake's end is
                // all there is.
                let _ = acceptor.accept(socket).await;
            });
        }
    });
    port
}

/// A loopback server that takes each connection, reads its request's head
/// and closes it unanswered, as a connection lost mid-call is.
async fn closing_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut read = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !read.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => read.extend_from_slice(&chunk[..n]),
                    }
                }
                drop(socket);
            });
        }
    });
    port
}

/// A loopback server that takes each connection and never says a word: a
/// TLS handshake with it never ends, and a request sent to it is never
/// answered. Each connection is held until the test ends.
async fn silent_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    port
}

/// A POST to `url` that waits `timeout` at most.
async fn post_within(url: &str, timeout: Duration) -> TransportError {
    HyperTransport::new()
        .unwrap()
        .post(url, Vec::new(), b"{}".to_vec(), timeout, Reach::Anywhere)
        .await
        .unwrap_err()
}

async fn post(url: &str) -> TransportError {
    HyperTransport::new()
        .unwrap()
        .post(
            url,
            Vec::new(),
            b"{}".to_vec(),
            Duration::from_secs(10),
            Reach::Anywhere,
        )
        .await
        .unwrap_err()
}

// A connection refused says so, before the client's words.
#[tokio::test]
async fn a_refused_connection_is_told_as_refused() {
    let error = post(&format!(
        "http://127.0.0.1:{}/v1/chat/completions",
        closed_port()
    ))
    .await;
    let TransportError::Connect(said) = &error else {
        panic!("{error:?}");
    };
    assert!(said.starts_with("the connection was refused ("), "{said}");
}

// A certificate no store trusts says it was not accepted.
#[tokio::test]
async fn an_untrusted_certificate_is_told_as_not_accepted() {
    let port = untrusted_tls_server().await;
    let error = post(&format!("https://127.0.0.1:{port}/v1/messages")).await;
    let TransportError::Connect(said) = &error else {
        panic!("{error:?}");
    };
    assert!(
        said.starts_with("the certificate was not accepted ("),
        "{said}"
    );
}

// A name that resolves to nothing says it did not resolve, whether a resolver
// answered that it does not exist or none could be asked. `.invalid` is
// reserved never to resolve (RFC 6761).
#[tokio::test]
async fn a_name_that_does_not_resolve_is_told_as_unresolved() {
    let error = post("https://oath-test.invalid/v1/messages").await;
    let TransportError::Connect(said) = &error else {
        panic!("{error:?}");
    };
    assert!(said.starts_with("the name did not resolve ("), "{said}");
}

// A connection made and then lost before any answer is not a connection
// refused: the request may have been sent, and billed.
#[tokio::test]
async fn a_connection_lost_once_made_is_not_told_as_never_made() {
    let port = closing_server().await;
    let error = post(&format!("http://127.0.0.1:{port}/v1/chat/completions")).await;
    assert!(matches!(error, TransportError::Interrupted(_)), "{error:?}");
}

// A connection whose handshake does not end within the call's time never took
// the request, so it was never sent, and says so; a request a connection took
// and nothing answered in time may have been billed, and is a timeout.
#[tokio::test]
async fn a_call_out_of_time_before_a_connection_took_it_was_never_sent() {
    let port = silent_server().await;
    let quick = Duration::from_millis(300);
    let error = post_within(&format!("https://127.0.0.1:{port}/v1/messages"), quick).await;
    let TransportError::Connect(said) = &error else {
        panic!("{error:?}");
    };
    assert!(said.starts_with("no connection was made within"), "{said}");
    let error = post_within(&format!("http://127.0.0.1:{port}/v1/messages"), quick).await;
    assert!(matches!(error, TransportError::Timeout(_)), "{error:?}");

    use oath_inference::contract::ProviderAdapter as _;
    let never_made = adapter_within(
        format!("https://127.0.0.1:{port}/v1/chat/completions"),
        quick,
    )
    .invoke(request())
    .await
    .unwrap_err();
    assert_eq!(never_made.class, ErrorClass::Network);
    assert_eq!(never_made.billed, Billed::NotSent);
    let unanswered = adapter_within(
        format!("http://127.0.0.1:{port}/v1/chat/completions"),
        quick,
    )
    .invoke(request())
    .await
    .unwrap_err();
    assert_eq!(unanswered.class, ErrorClass::Timeout);
    assert_eq!(unanswered.billed, Billed::Unknown);
}

// Each is a `NETWORK` failure, no class added, the cause in the adapter's
// message and its next step the same; a connection never made billed nothing,
// one lost once made perhaps anything.
#[tokio::test]
async fn a_transports_cause_reaches_the_adapters_error_as_a_network_failure() {
    use oath_inference::contract::ProviderAdapter as _;
    let error = adapter(format!(
        "http://127.0.0.1:{}/v1/chat/completions",
        closed_port()
    ))
    .invoke(request())
    .await
    .unwrap_err();
    assert_eq!(error.class, ErrorClass::Network);
    assert!(
        error.message.contains("the connection was refused"),
        "{}",
        error.message
    );
    assert_eq!(error.billed, Billed::NotSent);

    let port = closing_server().await;
    let error = adapter(format!("http://127.0.0.1:{port}/v1/chat/completions"))
        .invoke(request())
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::Network);
    assert_eq!(error.billed, Billed::Unknown);
}

/// A compatible adapter calling `endpoint` with a key.
fn adapter(endpoint: String) -> oath_inference::compatible::CompatibleAdapter {
    adapter_within(endpoint, Duration::from_secs(10))
}

/// A compatible adapter calling `endpoint` with a key, waiting `timeout` at
/// most.
fn adapter_within(
    endpoint: String,
    timeout: Duration,
) -> oath_inference::compatible::CompatibleAdapter {
    use oath_core::ids::CredentialBindingId;
    use oath_core::inference::{Modality, ModelConstraints, ReasoningIntensity};
    use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
    use oath_inference::credential::{CredentialBinding, CredentialResolver, Secret};

    #[derive(Debug)]
    struct Key;
    impl CredentialResolver for Key {
        fn resolve(
            &self,
            _: &str,
            _: &[oath_inference::credential::CredentialSource],
        ) -> Result<Secret, oath_inference::credential::CredentialError> {
            Ok(Secret::new("k".to_owned()))
        }
    }
    CompatibleAdapter::new(
        CompatibleDeployment {
            model: "m".into(),
            endpoint,
            constraints: ModelConstraints {
                context_limit: 8_000,
                output_limit: 1_000,
                supported_modalities: vec![Modality::Text],
                supported_reasoning: vec![ReasoningIntensity::Off],
                supports_tools: false,
                supports_structured_output: false,
                image_long_edge: None,
            },
            binding: Some(CredentialBinding::for_provider(
                CredentialBindingId::generate(),
                "local",
                "local",
                None,
            )),
            timeout,
            reach: Reach::Anywhere,
            request: serde_json::Map::new(),
        },
        Arc::new(Key),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

/// A request saying hello.
fn request() -> oath_inference::contract::InferenceRequest {
    use oath_core::ids::{ContextManifestId, InvocationId};
    use oath_core::inference::ReasoningIntensity;
    use oath_inference::contract::{InferenceRequest, SemanticContext};
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![oath_core::context::SemanticMessage::text(
                oath_core::context::SemanticRole::CurrentUser,
                oath_core::context::ContextAuthority::CurrentUserInstruction,
                "hello",
            )],
        ),
        ReasoningIntensity::Off,
    )
}

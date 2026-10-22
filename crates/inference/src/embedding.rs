//! Embedding sources.
//!
//! Two kinds, configured by the person, at most one at a time:
//!
//! - **An endpoint**, an OpenAI-compatible `/v1/embeddings` service, local or
//!   hosted, its key resolved by the host's credential resolver at the moment
//!   of a call. Nothing it returns is trusted beyond a vector of the
//!   configured dimension.
//! - **The local model**, [`PINNED_MODEL`], run on candle on the CPU in the
//!   host process, provisioned by an explicit install that checks every file
//!   against the digest this binary carries, and checked again when loaded.
//!
//! An [`Embedder`] is called synchronously, from wherever memory is written or
//! recalled. Each call's work runs on a thread of its own, so a network call
//! never needs the caller's async runtime and a call made from inside one
//! does not panic; the caller's thread waits for it, at most
//! [`EMBED_TIMEOUT`] a batch. A batch that outruns the timeout is abandoned
//! rather than cancelled: its thread finishes on its own.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::memory::EmbeddingSource;

use crate::credential::{CredentialBinding, CredentialResolver};
use crate::http::{HttpTransport, HyperTransport, Reach, TransportError};

/// The longest one embedding call may take. **Provisional:** a few seconds is
/// ample for a local model or a nearby endpoint; a recall waiting longer is
/// better served by its other channels.
pub const EMBED_TIMEOUT: Duration = Duration::from_secs(10);

/// The most texts one call embeds. **Provisional:** a batch that keeps a
/// local model's memory small and an endpoint's request well inside its limit.
pub const MAX_BATCH: usize = 32;

/// What a text is embedded as: some models encode a query differently from a
/// passage it should find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbedPurpose {
    /// A recall's query.
    Query,
    /// A memory's content.
    Passage,
}

/// Which model and deployment a vector comes from: an embedding space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbedderIdentity {
    /// Endpoint or local.
    pub source: EmbeddingSource,
    /// The model's name.
    pub model: String,
    /// Where it runs: the endpoint's URL, or the local model's directory.
    pub deployment: String,
    /// The vectors' length.
    pub dimensions: u32,
}

/// Why no vectors came back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmbedError {
    /// The source could not be reached, or did not answer.
    #[error("the embedding source failed: {0}")]
    Source(String),
    /// It answered with something other than one vector of the configured
    /// dimension per text.
    #[error("the embedding source answered malformed vectors: {0}")]
    Malformed(String),
    /// It took longer than [`EMBED_TIMEOUT`].
    #[error("the embedding source took longer than {0:?}")]
    Timeout(Duration),
    /// The local model is missing or does not match its digests.
    #[error("the local embedding model is unusable: {0}")]
    Model(String),
}

/// An embedding source.
pub trait Embedder: Send + Sync + std::fmt::Debug {
    /// The space its vectors belong to.
    fn identity(&self) -> &EmbedderIdentity;

    /// One vector per text, in order, each of [`EmbedderIdentity::dimensions`]
    /// finite numbers. Safe to call from inside an async runtime.
    ///
    /// # Errors
    ///
    /// Returns [`EmbedError`] when no usable vectors came back.
    fn embed(&self, texts: &[String], purpose: EmbedPurpose) -> Result<Vec<Vec<f32>>, EmbedError>;
}

/// Check what a source answered: one vector per text, each of `dimensions`
/// finite numbers.
///
/// # Errors
///
/// Returns [`EmbedError::Malformed`] otherwise.
pub fn checked(
    vectors: Vec<Vec<f32>>,
    texts: usize,
    dimensions: u32,
) -> Result<Vec<Vec<f32>>, EmbedError> {
    if vectors.len() != texts {
        return Err(EmbedError::Malformed(format!(
            "{} vectors for {texts} texts",
            vectors.len()
        )));
    }
    for vector in &vectors {
        if vector.len() != dimensions as usize {
            return Err(EmbedError::Malformed(format!(
                "a vector of {} dimensions, not {dimensions}",
                vector.len()
            )));
        }
        if vector.iter().any(|v| !v.is_finite()) {
            return Err(EmbedError::Malformed(
                "a vector that is not finite".to_owned(),
            ));
        }
    }
    Ok(vectors)
}

/// Run `work` on a thread of its own, within [`EMBED_TIMEOUT`].
fn bounded<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, EmbedError> + Send + 'static,
) -> Result<T, EmbedError> {
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("oath-embed".to_owned())
        .spawn(move || {
            let _ = send.send(work());
        })
        .map_err(|e| EmbedError::Source(e.to_string()))?;
    receive
        .recv_timeout(EMBED_TIMEOUT)
        .map_err(|_| EmbedError::Timeout(EMBED_TIMEOUT))?
}

// ── The local model ─────────────────────────────────────────────────────────

/// A model file and the SHA-256 its publisher states for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedFile {
    /// Its path within the model's repository.
    pub path: &'static str,
    /// Its SHA-256, hex.
    pub sha256: &'static str,
    /// Its size, the most a download of it may be.
    pub bytes: u64,
}

/// The pinned local model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedModel {
    /// Its name, as its publisher gives it.
    pub name: &'static str,
    /// The repository revision every file is fetched at.
    pub revision: &'static str,
    /// The vectors' length.
    pub dimensions: u32,
    /// What a query is prefixed with, as the model's publisher recommends
    /// for finding passages with a short query.
    pub query_prefix: &'static str,
    /// The files it needs.
    pub files: &'static [PinnedFile],
}

/// BAAI's bge-small-en-v1.5: MIT, 384 dimensions, CLS pooling, English.
pub const PINNED_MODEL: PinnedModel = PinnedModel {
    name: "BAAI/bge-small-en-v1.5",
    revision: "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a",
    dimensions: 384,
    query_prefix: "Represent this sentence for searching relevant passages: ",
    files: &[
        PinnedFile {
            path: "config.json",
            sha256: "094f8e891b932f2000c92cfc663bac4c62069f5d8af5b5278c4306aef3084750",
            bytes: 743,
        },
        PinnedFile {
            path: "tokenizer.json",
            sha256: "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66",
            bytes: 711_396,
        },
        PinnedFile {
            path: "model.safetensors",
            sha256: "3c9f31665447c8911517620762200d2245a2518d6e7208acc78cd9db317e21ad",
            bytes: 133_466_304,
        },
    ],
};

/// The longest tokens a passage is cut to: the model's position limit.
const MAX_TOKENS: usize = 512;

/// The directory the pinned model is installed in under `data_dir`: one per
/// model and revision, so a different model is a different directory, as a
/// different Python runtime is.
#[must_use]
pub fn local_model_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("embedders").join(format!(
        "{}-{}",
        PINNED_MODEL.name.replace('/', "--"),
        &PINNED_MODEL.revision[..12]
    ))
}

/// Whether the pinned model is installed under `data_dir`, every file there
/// and of its size. The digests are checked when it is loaded.
#[must_use]
pub fn local_model_installed(data_dir: &Path) -> Option<PathBuf> {
    let dir = local_model_dir(data_dir);
    PINNED_MODEL
        .files
        .iter()
        .all(|f| std::fs::metadata(dir.join(f.path)).is_ok_and(|m| m.len() == f.bytes))
        .then_some(dir)
}

/// Download the pinned model into `data_dir`, every file checked against its
/// digest; a file already there and matching is kept. Returns its directory.
///
/// # Errors
///
/// Returns [`EmbedError::Model`] when a file could not be fetched or did not
/// match.
pub async fn install_local_model(data_dir: &Path) -> Result<PathBuf, EmbedError> {
    let dir = local_model_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| EmbedError::Model(e.to_string()))?;
    let transport = HyperTransport::new().map_err(|e| EmbedError::Model(e.to_string()))?;
    for file in PINNED_MODEL.files {
        let dest = dir.join(file.path);
        if sha256_of(&dest).is_ok_and(|d| d == file.sha256) {
            continue;
        }
        let url = format!(
            "https://huggingface.co/{}/resolve/{}/{}",
            PINNED_MODEL.name, PINNED_MODEL.revision, file.path
        );
        transport
            .download_verified(
                &url,
                &dest,
                file.sha256,
                file.bytes,
                Duration::from_secs(30 * 60),
            )
            .await
            .map_err(|e| EmbedError::Model(format!("{}: {e}", file.path)))?;
    }
    Ok(dir)
}

fn sha256_of(path: &Path) -> std::io::Result<String> {
    use sha2::Digest as _;
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// The pinned model, loaded and run on the CPU.
pub struct LocalEmbedder {
    identity: EmbedderIdentity,
    model: Arc<candle_transformers::models::bert::BertModel>,
    tokenizer: Arc<tokenizers::Tokenizer>,
}

impl std::fmt::Debug for LocalEmbedder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalEmbedder")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl LocalEmbedder {
    /// Load the pinned model from `dir`, every file checked against its
    /// digest first.
    ///
    /// # Errors
    ///
    /// Returns [`EmbedError::Model`] for a file that is missing, does not
    /// match, or does not load.
    pub fn load(dir: &Path) -> Result<Self, EmbedError> {
        for file in PINNED_MODEL.files {
            let digest = sha256_of(&dir.join(file.path))
                .map_err(|e| EmbedError::Model(format!("{}: {e}", file.path)))?;
            if digest != file.sha256 {
                return Err(EmbedError::Model(format!(
                    "{} does not match its pinned digest; run `oath memory install-embedder`",
                    file.path
                )));
            }
        }
        let model_error = |e: &dyn std::fmt::Display| EmbedError::Model(e.to_string());
        let config: candle_transformers::models::bert::Config = serde_json::from_slice(
            &std::fs::read(dir.join("config.json")).map_err(|e| model_error(&e))?,
        )
        .map_err(|e| model_error(&e))?;
        let mut tokenizer = tokenizers::Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| model_error(&e))?;
        tokenizer.with_padding(Some(tokenizers::PaddingParams::default()));
        tokenizer
            .with_truncation(Some(tokenizers::TruncationParams {
                max_length: MAX_TOKENS,
                ..Default::default()
            }))
            .map_err(|e| model_error(&e))?;
        let weights = std::fs::read(dir.join("model.safetensors")).map_err(|e| model_error(&e))?;
        let vb = candle_nn::VarBuilder::from_buffered_safetensors(
            weights,
            candle_core::DType::F32,
            &candle_core::Device::Cpu,
        )
        .map_err(|e| model_error(&e))?;
        let model = candle_transformers::models::bert::BertModel::load(vb, &config)
            .map_err(|e| model_error(&e))?;
        Ok(Self {
            identity: EmbedderIdentity {
                source: EmbeddingSource::Local,
                model: PINNED_MODEL.name.to_owned(),
                deployment: format!("local:{}", PINNED_MODEL.revision),
                dimensions: PINNED_MODEL.dimensions,
            },
            model: Arc::new(model),
            tokenizer: Arc::new(tokenizer),
        })
    }

    fn run(
        model: &candle_transformers::models::bert::BertModel,
        tokenizer: &tokenizers::Tokenizer,
        texts: Vec<String>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        use candle_core::Tensor;
        let error = |e: &dyn std::fmt::Display| EmbedError::Model(e.to_string());
        let device = candle_core::Device::Cpu;
        let encodings = tokenizer.encode_batch(texts, true).map_err(|e| error(&e))?;
        let ids = encodings
            .iter()
            .map(|e| Tensor::new(e.get_ids(), &device))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| error(&e))?;
        let mask = encodings
            .iter()
            .map(|e| Tensor::new(e.get_attention_mask(), &device))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| error(&e))?;
        let ids = Tensor::stack(&ids, 0).map_err(|e| error(&e))?;
        let mask = Tensor::stack(&mask, 0).map_err(|e| error(&e))?;
        let types = ids.zeros_like().map_err(|e| error(&e))?;
        let hidden = model
            .forward(&ids, &types, Some(&mask))
            .map_err(|e| error(&e))?;
        // CLS pooling, then unit length: the model's own pooling.
        let cls = hidden
            .narrow(1, 0, 1)
            .and_then(|t| t.squeeze(1))
            .map_err(|e| error(&e))?;
        let norm = cls
            .sqr()
            .and_then(|t| t.sum_keepdim(1))
            .and_then(|t| t.sqrt())
            .map_err(|e| error(&e))?;
        cls.broadcast_div(&norm)
            .and_then(|t| t.to_vec2::<f32>())
            .map_err(|e| error(&e))
    }
}

impl Embedder for LocalEmbedder {
    fn identity(&self) -> &EmbedderIdentity {
        &self.identity
    }

    fn embed(&self, texts: &[String], purpose: EmbedPurpose) -> Result<Vec<Vec<f32>>, EmbedError> {
        let prepared: Vec<String> = texts
            .iter()
            .map(|t| match purpose {
                EmbedPurpose::Query => format!("{}{t}", PINNED_MODEL.query_prefix),
                EmbedPurpose::Passage => t.clone(),
            })
            .collect();
        // A batch is padded to its longest text, so batches are made by
        // padded cost, not by count, from texts sorted by length: one long
        // memory never makes thirty-one short ones wait on it (found, where a
        // count of 32 timed out).
        let mut order: Vec<usize> = (0..prepared.len()).collect();
        order.sort_by_key(|&i| prepared[i].len());
        let mut out: Vec<Option<Vec<f32>>> = vec![None; prepared.len()];
        let mut start = 0;
        while start < order.len() {
            let mut end = start;
            loop {
                end += 1;
                if end >= order.len() {
                    break;
                }
                let longest = estimated_tokens(&prepared[order[end]]);
                if longest * (end - start + 1) > LOCAL_BATCH_TOKENS || end - start + 1 > MAX_BATCH {
                    break;
                }
            }
            let batch: Vec<String> = order[start..end]
                .iter()
                .map(|&i| prepared[i].clone())
                .collect();
            let (model, tokenizer) = (Arc::clone(&self.model), Arc::clone(&self.tokenizer));
            let vectors = bounded(move || Self::run(&model, &tokenizer, batch))?;
            for (&i, vector) in order[start..end].iter().zip(vectors) {
                out[i] = Some(vector);
            }
            start = end;
        }
        checked(
            out.into_iter().flatten().collect(),
            texts.len(),
            self.identity.dimensions,
        )
    }
}

/// The most padded tokens one local batch holds. **Provisional:** measured on
/// an eight-core CPU, a batch of this cost runs in a few seconds, well inside
/// [`EMBED_TIMEOUT`]; a single text at the model's limit is always a batch of
/// its own.
pub const LOCAL_BATCH_TOKENS: usize = 2048;

/// A text's tokens, estimated from its length: about four bytes a token,
/// bounded by what the model reads.
fn estimated_tokens(text: &str) -> usize {
    (text.len() / 4 + 2).min(MAX_TOKENS)
}

// ── An endpoint ─────────────────────────────────────────────────────────────

/// An OpenAI-compatible `/v1/embeddings` endpoint.
#[derive(Debug)]
pub struct EndpointEmbedder {
    identity: EmbedderIdentity,
    url: String,
    credential: Option<(CredentialBinding, Arc<dyn CredentialResolver>)>,
    transport: Arc<dyn HttpTransport>,
}

impl EndpointEmbedder {
    /// The endpoint at `url` (the full URL of its embeddings route), serving
    /// `model` with vectors of `dimensions`, its key, if it needs one, named
    /// by `credential` and resolved by `resolver` at each call.
    ///
    /// # Errors
    ///
    /// Returns [`EmbedError::Source`] for a URL the transport would refuse,
    /// plain HTTP off this machine among them, or no usable transport.
    pub fn new(
        url: &str,
        model: &str,
        dimensions: u32,
        credential: Option<(CredentialBinding, Arc<dyn CredentialResolver>)>,
    ) -> Result<Self, EmbedError> {
        let transport = HyperTransport::new().map_err(|e| EmbedError::Source(e.to_string()))?;
        Self::with_transport(url, model, dimensions, credential, Arc::new(transport))
    }

    /// As [`EndpointEmbedder::new`], over `transport`.
    ///
    /// # Errors
    ///
    /// As [`EndpointEmbedder::new`].
    pub fn with_transport(
        url: &str,
        model: &str,
        dimensions: u32,
        credential: Option<(CredentialBinding, Arc<dyn CredentialResolver>)>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self, EmbedError> {
        crate::http::check_url(url)
            .map_err(|e: TransportError| EmbedError::Source(e.to_string()))?;
        if dimensions == 0 || model.is_empty() {
            return Err(EmbedError::Source(
                "an endpoint names a model and its dimensions".to_owned(),
            ));
        }
        Ok(Self {
            identity: EmbedderIdentity {
                source: EmbeddingSource::Endpoint,
                model: model.to_owned(),
                deployment: url.to_owned(),
                dimensions,
            },
            url: url.to_owned(),
            credential,
            transport,
        })
    }
}

#[derive(serde::Deserialize)]
struct EmbeddingsResponse {
    data: Vec<EmbeddingDatum>,
}

#[derive(serde::Deserialize)]
struct EmbeddingDatum {
    index: usize,
    embedding: Vec<f32>,
}

impl Embedder for EndpointEmbedder {
    fn identity(&self) -> &EmbedderIdentity {
        &self.identity
    }

    fn embed(&self, texts: &[String], _purpose: EmbedPurpose) -> Result<Vec<Vec<f32>>, EmbedError> {
        let mut out = Vec::with_capacity(texts.len());
        for batch in texts.chunks(MAX_BATCH) {
            let body = serde_json::to_vec(&serde_json::json!({
                "model": self.identity.model,
                "input": batch,
            }))
            .map_err(|e| EmbedError::Source(e.to_string()))?;
            let mut headers = vec![(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            )];
            if let Some((binding, resolver)) = &self.credential {
                // Resolved at the call, held for it alone.
                let secret = binding
                    .resolve(resolver.as_ref())
                    .map_err(|e| EmbedError::Source(e.to_string()))?;
                let value =
                    http::HeaderValue::from_str(&format!("Bearer {}", secret.expose_to_send()))
                        .map_err(|_| {
                            EmbedError::Source("the credential is not a header value".to_owned())
                        })?;
                headers.push((http::header::AUTHORIZATION, value));
            }
            let (transport, url, count) =
                (Arc::clone(&self.transport), self.url.clone(), batch.len());
            let response = bounded(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| EmbedError::Source(e.to_string()))?;
                runtime
                    .block_on(transport.post(&url, headers, body, EMBED_TIMEOUT, Reach::Anywhere))
                    .map_err(|e| match e {
                        TransportError::Timeout(t) => EmbedError::Timeout(t),
                        other => EmbedError::Source(other.to_string()),
                    })
            })?;
            if !(200..300).contains(&response.status) {
                return Err(EmbedError::Source(format!("status {}", response.status)));
            }
            let mut parsed: EmbeddingsResponse = serde_json::from_slice(&response.body)
                .map_err(|e| EmbedError::Malformed(e.to_string()))?;
            parsed.data.sort_by_key(|d| d.index);
            if parsed.data.iter().enumerate().any(|(i, d)| d.index != i)
                || parsed.data.len() != count
            {
                return Err(EmbedError::Malformed(
                    "the vectors' indices do not match the texts".to_owned(),
                ));
            }
            out.extend(parsed.data.into_iter().map(|d| d.embedding));
        }
        checked(out, texts.len(), self.identity.dimensions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vector_of_the_wrong_length_or_not_finite_is_refused() {
        assert!(checked(vec![vec![0.1, 0.2]], 1, 2).is_ok());
        assert!(matches!(
            checked(vec![vec![0.1]], 1, 2),
            Err(EmbedError::Malformed(_))
        ));
        assert!(matches!(
            checked(vec![vec![f32::NAN, 0.0]], 1, 2),
            Err(EmbedError::Malformed(_))
        ));
        assert!(matches!(
            checked(vec![], 1, 2),
            Err(EmbedError::Malformed(_))
        ));
    }

    // An endpoint off this machine is reached over HTTPS only.
    #[test]
    fn an_endpoint_in_the_clear_off_this_machine_is_refused() {
        assert!(
            EndpointEmbedder::new("http://embeddings.example/v1/embeddings", "m", 8, None).is_err()
        );
        assert!(
            EndpointEmbedder::new("http://127.0.0.1:11434/v1/embeddings", "m", 8, None).is_ok()
        );
        assert!(
            EndpointEmbedder::new("https://embeddings.example/v1/embeddings", "m", 0, None)
                .is_err()
        );
    }

    #[test]
    fn the_pinned_model_is_pinned_to_a_revision_and_digests() {
        assert_eq!(PINNED_MODEL.revision.len(), 40);
        for file in PINNED_MODEL.files {
            assert_eq!(file.sha256.len(), 64, "{}", file.path);
        }
    }

    #[test]
    fn a_missing_local_model_is_not_installed_and_does_not_load() {
        let dir = tempfile_dir();
        assert!(local_model_installed(&dir).is_none());
        assert!(matches!(
            LocalEmbedder::load(&local_model_dir(&dir)),
            Err(EmbedError::Model(_))
        ));
    }

    /// One request as sent: its headers, and its JSON body.
    type Sent = (Vec<(String, String)>, serde_json::Value);

    /// A transport that answers with `body` and records what it was sent.
    #[derive(Debug)]
    struct Canned {
        body: String,
        sent: std::sync::Mutex<Vec<Sent>>,
    }

    #[async_trait::async_trait]
    impl HttpTransport for Canned {
        async fn post(
            &self,
            _url: &str,
            headers: Vec<(http::HeaderName, http::HeaderValue)>,
            body: Vec<u8>,
            _timeout: Duration,
            _reach: Reach,
        ) -> Result<crate::http::HttpResponse, TransportError> {
            self.sent.lock().unwrap().push((
                headers
                    .iter()
                    .map(|(n, v)| (n.to_string(), v.to_str().unwrap_or_default().to_owned()))
                    .collect(),
                serde_json::from_slice(&body).unwrap(),
            ));
            Ok(crate::http::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: self.body.clone().into_bytes(),
                peer: None,
            })
        }
    }

    #[derive(Debug)]
    struct Key;

    impl CredentialResolver for Key {
        fn resolve(
            &self,
            _name: &str,
            _sources: &[crate::credential::CredentialSource],
        ) -> Result<crate::credential::Secret, crate::credential::CredentialError> {
            Ok(crate::credential::Secret::new("test-key".to_owned()))
        }
    }

    fn endpoint(body: &str, keyed: bool) -> (EndpointEmbedder, Arc<Canned>) {
        let canned = Arc::new(Canned {
            body: body.to_owned(),
            sent: std::sync::Mutex::new(Vec::new()),
        });
        let credential = keyed.then(|| {
            (
                CredentialBinding::for_provider(
                    oath_core::ids::CredentialBindingId::generate(),
                    "embeddings",
                    "embeddings",
                    None,
                ),
                Arc::new(Key) as Arc<dyn CredentialResolver>,
            )
        });
        let embedder = EndpointEmbedder::with_transport(
            "https://embeddings.example/v1/embeddings",
            "text-embed",
            2,
            credential,
            Arc::clone(&canned) as Arc<dyn HttpTransport>,
        )
        .unwrap();
        (embedder, canned)
    }

    // Provider contract: the request is OpenAI-compatible, the key travels
    // only as a bearer token, and vectors come back in the texts' order
    // whatever order the endpoint lists them in.
    #[test]
    fn an_endpoint_is_asked_in_the_openai_shape_and_answered_in_order() {
        let (embedder, canned) = endpoint(
            r#"{"data":[{"index":1,"embedding":[0.0,1.0]},{"index":0,"embedding":[1.0,0.0]}]}"#,
            true,
        );
        let vectors = embedder
            .embed(
                &["first".to_owned(), "second".to_owned()],
                EmbedPurpose::Passage,
            )
            .unwrap();
        assert_eq!(vectors, vec![vec![1.0, 0.0], vec![0.0, 1.0]]);
        let sent = canned.sent.lock().unwrap();
        let (headers, body) = &sent[0];
        assert_eq!(body["model"], "text-embed");
        assert_eq!(body["input"], serde_json::json!(["first", "second"]));
        assert!(
            headers
                .iter()
                .any(|(n, v)| n == "authorization" && v == "Bearer test-key")
        );
    }

    #[test]
    fn an_endpoints_vectors_of_the_wrong_dimension_or_count_are_refused() {
        let (embedder, _) = endpoint(r#"{"data":[{"index":0,"embedding":[1.0,0.0,0.0]}]}"#, false);
        assert!(matches!(
            embedder.embed(&["x".to_owned()], EmbedPurpose::Query),
            Err(EmbedError::Malformed(_))
        ));
        let (embedder, canned) = endpoint(r#"{"data":[]}"#, false);
        assert!(
            embedder
                .embed(&["x".to_owned()], EmbedPurpose::Query)
                .is_err()
        );
        let sent = canned.sent.lock().unwrap();
        assert!(
            sent[0].0.iter().all(|(n, _)| n != "authorization"),
            "no key was configured"
        );
    }

    // The pinned model, run for real where it is installed: set
    // `OATH_EMBEDDER_DIR` to a directory holding its files.
    #[test]
    #[ignore = "needs the pinned model's files; set OATH_EMBEDDER_DIR"]
    fn the_local_model_places_a_question_near_its_answer() {
        let dir = PathBuf::from(std::env::var("OATH_EMBEDDER_DIR").expect("OATH_EMBEDDER_DIR"));
        let embedder = LocalEmbedder::load(&dir).unwrap();
        let passages = embedder
            .embed(
                &[
                    "Deploys go out on Tuesdays".to_owned(),
                    "I prefer fish as my shell".to_owned(),
                ],
                EmbedPurpose::Passage,
            )
            .unwrap();
        let query = embedder
            .embed(&["when do we deploy?".to_owned()], EmbedPurpose::Query)
            .unwrap();
        let cosine = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>();
        assert_eq!(query[0].len(), 384);
        assert!(cosine(&query[0], &passages[0]) > cosine(&query[0], &passages[1]) + 0.1);
    }

    // Found: one long memory among short ones timed out the whole batch. Run
    // where the model is installed.
    #[test]
    #[ignore = "needs the pinned model's files; set OATH_EMBEDDER_DIR"]
    fn one_long_memory_does_not_time_out_a_batch_of_short_ones() {
        let dir = PathBuf::from(std::env::var("OATH_EMBEDDER_DIR").expect("OATH_EMBEDDER_DIR"));
        let embedder = LocalEmbedder::load(&dir).unwrap();
        let long = "the store keeps its ledger in sqlite and its artifacts on disk. ".repeat(80);
        let mut texts: Vec<String> = (0..31)
            .map(|i| format!("short memory number {i}"))
            .collect();
        texts.push(long[..4000].to_owned());
        let vectors = embedder.embed(&texts, EmbedPurpose::Passage).unwrap();
        assert_eq!(vectors.len(), 32);
        assert!(vectors.iter().all(|v| v.len() == 384));
    }

    fn tempfile_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oath-embed-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }
}

//! The host's end of a runtime plugin's connection.
//!
//! JSON-RPC 2.0, one message a line, over the plugin's standard streams: the
//! framing, its line bound and the refusal of a plugin's own requests are
//! the MCP stdio transport's, which built and which this reuses rather than
//! copies. The methods are the plugin interface's, not MCP's.
//!
//! At its start the host sends `initialize`, naming the interfaces it serves
//! at their versions; the plugin answers with the interfaces and versions it
//! serves; the host agrees, for each interface the plugin's manifest
//! declares, the newest version all three name, tells the plugin so in an
//! `initialized` notification, and refuses a plugin that agrees none. An
//! interface the manifest does not declare is a malformed answer: the
//! manifest is what a person reviewed and enabled.
//!
//! `TELEMETRY_EXPORTER` 1 has `export`, which is given a batch of the trace
//! projection and answers the body to send and its media type, the body
//! base64; `health`; and `shutdown`. Every request has a
//! deadline; a plugin that misses it, answers wrongly or closes its output
//! has failed, and the host's answer to a failure is the plugin host's
//! (`oath_runtime::plugins`), never this client's.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use oath_core::plugin::{AgreedInterface, PluginInterface};

use crate::mcp::jsonrpc::{McpError, notification, request};
use crate::mcp::transport::Transport;
use crate::plugin::DeclaredInterface;

/// How long a plugin has to start and answer `initialize`. **Provisional**:
/// a native plugin answers in milliseconds and a Python one once its
/// interpreter has started, a second or two; ten allows a slow start without
/// leaving a broken plugin unnoticed.
pub const INITIALIZE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a plugin has to answer `health`. **Provisional**: the answer is
/// a flag and a sentence; five seconds is ample for a plugin that is well.
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a plugin has to answer `shutdown`. **Provisional**: as `health`;
/// a plugin that does not answer in time is stopped anyway.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a plugin has to render one batch. **Provisional**: a batch is a
/// few hundred records, which an encoder renders in milliseconds; thirty
/// seconds allows a slow interpreter without letting a stuck one hold the
/// delivery back for long.
pub const EXPORT_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest body a plugin may answer `export` with, decoded.
/// **Provisional**: a batch of a few hundred records renders to tens of
/// kilobytes in OTLP; a mebibyte is room for a verbose format, and a body
/// past it is a failure rather than a send.
pub const MAX_EXPORT_BODY_BYTES: usize = 1024 * 1024;

/// The longest media type a body may name. **Provisional**: RFC 6838 bounds
/// each name at 127 characters.
pub const MAX_MEDIA_TYPE_CHARS: usize = 127;

/// How long a plugin has to answer each request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadlines {
    /// For `initialize`.
    pub initialize: Duration,
    /// For `health`.
    pub health: Duration,
    /// For `shutdown`.
    pub shutdown: Duration,
    /// For `export`.
    pub export: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            initialize: INITIALIZE_TIMEOUT,
            health: HEALTH_TIMEOUT,
            shutdown: SHUTDOWN_TIMEOUT,
            export: EXPORT_TIMEOUT,
        }
    }
}

/// The most interfaces an `initialize` answer may name. **Provisional**:
/// this host serves one; sixteen leaves room for the classes while a runaway
/// answer is refused.
pub const MAX_ANSWERED_INTERFACES: usize = 16;

/// The most versions an answer may name for one interface. **Provisional**:
/// an interface's versions are counted on fingers; 64 is far beyond.
pub const MAX_ANSWERED_VERSIONS: usize = 64;

/// The longest detail kept from a plugin's own words. **Provisional**: a
/// sentence, as a remote error's message is cut (`crate::mcp::jsonrpc`).
pub const MAX_DETAIL_CHARS: usize = 500;

/// How a plugin failed to answer, or answered wrongly.
///
/// Each is a failure of the plugin, and none carries more of what the plugin
/// said than [`MAX_DETAIL_CHARS`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PluginError {
    /// Its streams failed, or it closed its output.
    #[error("the plugin could not be reached: {0}")]
    Transport(String),
    /// No answer by the deadline.
    #[error("the plugin did not answer in time")]
    Timeout,
    /// It said something that is not the interface's protocol.
    #[error("the plugin broke the protocol: {0}")]
    Protocol(String),
    /// It answered with a JSON-RPC error.
    #[error("the plugin refused: {message} ({code})")]
    Remote {
        /// Its code.
        code: i64,
        /// Its message, cut.
        message: String,
    },
    /// It and the host agreed no interface.
    #[error("the plugin agreed no interface this host serves at a version both serve")]
    NoInterface,
    /// More than a bound allows.
    #[error("the plugin sent more than the bound on {0}")]
    TooLarge(&'static str),
}

impl From<McpError> for PluginError {
    fn from(error: McpError) -> Self {
        // The transport's words name a server; a plugin's failure is told in
        // its own.
        match error {
            McpError::Timeout => Self::Timeout,
            McpError::Remote { code, message } => Self::Remote { code, message },
            McpError::TooLarge(what) => Self::TooLarge(what),
            McpError::Protocol(detail) => Self::Protocol(detail),
            McpError::Transport(detail) | McpError::Interrupted(detail) => {
                Self::Transport(detail.replace("the server", "the plugin"))
            }
            McpError::Version(_)
            | McpError::SessionExpired
            | McpError::Credential(_)
            | McpError::Unauthorized(_)
            | McpError::Forbidden(_)
            | McpError::SignInNeeded(_) => Self::Protocol(error.to_string()),
        }
    }
}

/// What a plugin said of its health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    /// Whether it says it can serve.
    pub healthy: bool,
    /// Why not, or anything it adds, cut.
    pub detail: Option<String>,
}

/// What a plugin answered `export` with: the body the host sends, and what
/// it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBody {
    /// Its media type, sent as the request's `Content-Type`.
    pub media_type: String,
    /// The body, decoded.
    pub body: Vec<u8>,
}

/// A connection to one plugin, initialized.
#[derive(Debug)]
pub struct PluginClient<T> {
    transport: T,
    next: AtomicU64,
    agreed: Vec<AgreedInterface>,
    deadlines: Deadlines,
}

impl<T: Transport> PluginClient<T> {
    /// Initialize the plugin over `transport`, agreeing what both it and
    /// `declared`, its manifest's interfaces, name with what this host
    /// serves.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::NoInterface`] when nothing is agreed, and
    /// another [`PluginError`] when the plugin does not answer in time or
    /// answers wrongly.
    pub async fn connect(
        transport: T,
        declared: &[DeclaredInterface],
    ) -> Result<Self, PluginError> {
        Self::connect_within(transport, declared, Deadlines::default()).await
    }

    /// As [`Self::connect`], each request bounded by `deadlines`.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`].
    pub async fn connect_within(
        transport: T,
        declared: &[DeclaredInterface],
        deadlines: Deadlines,
    ) -> Result<Self, PluginError> {
        let client = Self {
            transport,
            next: AtomicU64::new(1),
            agreed: Vec::new(),
            deadlines,
        };
        let served: Vec<Value> = declared
            .iter()
            .map(|d| {
                json!({
                    "name": interface_name(d.interface),
                    "versions": d.interface.served_versions(),
                })
            })
            .collect();
        let answer = client
            .call(
                "initialize",
                json!({
                    "host": {"name": "oath", "version": env!("CARGO_PKG_VERSION")},
                    "interfaces": served,
                }),
                deadlines.initialize,
            )
            .await?;
        let agreed = agree(declared, &answer)?;
        client
            .transport
            .notify(&notification(
                "initialized",
                json!({"interfaces": agreed.iter().map(|a| json!({
                    "name": interface_name(a.interface),
                    "version": a.version,
                })).collect::<Vec<_>>()}),
            ))
            .await?;
        Ok(Self { agreed, ..client })
    }

    /// What it and the host agreed.
    #[must_use]
    pub fn agreed(&self) -> &[AgreedInterface] {
        &self.agreed
    }

    /// The version of `interface` agreed, if it was.
    #[must_use]
    pub fn version_of(&self, interface: PluginInterface) -> Option<u32> {
        self.agreed
            .iter()
            .find(|a| a.interface == interface)
            .map(|a| a.version)
    }

    /// Ask it whether it is well.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] when it does not answer in time or answers
    /// wrongly.
    pub async fn health(&self) -> Result<Health, PluginError> {
        let answer = self
            .call("health", json!({}), self.deadlines.health)
            .await?;
        let healthy = answer
            .get("healthy")
            .and_then(Value::as_bool)
            .ok_or_else(|| PluginError::Protocol("a health answer without `healthy`".into()))?;
        let detail = match answer.get("detail") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(cut(text)),
            Some(_) => {
                return Err(PluginError::Protocol(
                    "a health answer whose `detail` is not text".into(),
                ));
            }
        };
        Ok(Health { healthy, detail })
    }

    /// Have it render `batch`, the trace projection, for its destination.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::NoInterface`] when it agreed no
    /// `TELEMETRY_EXPORTER`, [`PluginError::TooLarge`] for a body past
    /// [`MAX_EXPORT_BODY_BYTES`], and another [`PluginError`] when it does
    /// not answer in time or answers wrongly: a media type that is not one,
    /// or a body that is not base64.
    pub async fn export<B: serde::Serialize + Sync>(
        &self,
        batch: &B,
    ) -> Result<ExportBody, PluginError> {
        if self
            .version_of(PluginInterface::TelemetryExporter)
            .is_none()
        {
            return Err(PluginError::NoInterface);
        }
        let params = serde_json::to_value(batch)
            .map_err(|e| PluginError::Protocol(format!("a batch that is not JSON: {e}")))?;
        let answer = self.call("export", params, self.deadlines.export).await?;
        let media_type = answer
            .get("media_type")
            .and_then(Value::as_str)
            .filter(|m| is_media_type(m))
            .ok_or_else(|| {
                PluginError::Protocol("an export answer without a valid `media_type`".into())
            })?
            .to_owned();
        let encoded = answer
            .get("body")
            .and_then(Value::as_str)
            .ok_or_else(|| PluginError::Protocol("an export answer without `body`".into()))?;
        // Bounded before it is decoded: four characters carry three bytes.
        if encoded.len() > MAX_EXPORT_BODY_BYTES.div_ceil(3) * 4 + 4 {
            return Err(PluginError::TooLarge("its body"));
        }
        let body = crate::encoding::decode_base64(encoded)
            .ok_or_else(|| PluginError::Protocol("a body that is not base64".into()))?;
        if body.len() > MAX_EXPORT_BODY_BYTES {
            return Err(PluginError::TooLarge("its body"));
        }
        Ok(ExportBody { media_type, body })
    }

    /// Ask it to stop. It answers, then exits once its input closes; the
    /// caller closes it, and stops the process if it does not exit.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] when it does not answer in time.
    pub async fn shutdown(&self) -> Result<(), PluginError> {
        self.call("shutdown", json!({}), self.deadlines.shutdown)
            .await
            .map(|_| ())
    }

    /// One request, within `timeout`. A plugin that misses its deadline is
    /// not told: it has failed, and the host stops it.
    async fn call(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, PluginError> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let message = request(id, method, params);
        let exchange = tokio::time::timeout(timeout, self.transport.exchange(&message, id))
            .await
            .map_err(|_| PluginError::Timeout)??;
        exchange
            .outcome
            .map_err(|(code, message)| PluginError::Remote {
                code,
                message: cut(&message),
            })
    }
}

/// An interface's name on the wire: its domain name, as its manifest
/// spells it.
#[must_use]
pub fn interface_name(interface: PluginInterface) -> &'static str {
    match interface {
        PluginInterface::TelemetryExporter => "TELEMETRY_EXPORTER",
    }
}

fn interface_named(name: &str) -> Option<PluginInterface> {
    [PluginInterface::TelemetryExporter]
        .into_iter()
        .find(|i| interface_name(*i) == name)
}

/// What the plugin's `initialize` answer and its manifest agree with this
/// host: for each declared interface the plugin answered, the newest
/// version all three name.
fn agree(
    declared: &[DeclaredInterface],
    answer: &Value,
) -> Result<Vec<AgreedInterface>, PluginError> {
    let answered = answer
        .get("interfaces")
        .and_then(Value::as_array)
        .ok_or_else(|| PluginError::Protocol("an initialize answer without `interfaces`".into()))?;
    if answered.len() > MAX_ANSWERED_INTERFACES {
        return Err(PluginError::TooLarge("interfaces"));
    }
    let mut agreed: Vec<AgreedInterface> = Vec::new();
    for entry in answered {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| PluginError::Protocol("an interface without a `name`".into()))?;
        let versions = entry
            .get("versions")
            .and_then(Value::as_array)
            .ok_or_else(|| PluginError::Protocol("an interface without `versions`".into()))?;
        if versions.len() > MAX_ANSWERED_VERSIONS {
            return Err(PluginError::TooLarge("versions"));
        }
        let versions = versions
            .iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| PluginError::Protocol("a version that is not a number".into()))
            })
            .collect::<Result<Vec<u32>, _>>()?;
        let declaration = interface_named(name)
            .and_then(|interface| declared.iter().find(|d| d.interface == interface))
            .ok_or_else(|| {
                PluginError::Protocol(format!(
                    "it answered the interface `{}`, which its manifest does not declare",
                    cut(name)
                ))
            })?;
        if agreed.iter().any(|a| a.interface == declaration.interface) {
            return Err(PluginError::Protocol(format!(
                "it answered the interface `{name}` twice"
            )));
        }
        let newest =
            declaration.versions.iter().rev().find(|v| {
                versions.contains(v) && declaration.interface.served_versions().contains(v)
            });
        if let Some(version) = newest {
            agreed.push(AgreedInterface {
                interface: declaration.interface,
                version: *version,
            });
        }
    }
    if agreed.is_empty() {
        return Err(PluginError::NoInterface);
    }
    Ok(agreed)
}

/// Whether `text` is a media type a request may carry: `type/subtype`, each
/// an RFC 9110 token, then parameters, printable ASCII throughout, so it can
/// end no header and start no other. An editor's attachment's media type is
/// held to it too.
#[must_use]
pub fn is_media_type(text: &str) -> bool {
    let token = |t: &str| {
        !t.is_empty()
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
    };
    let essence = text.split(';').next().unwrap_or("").trim();
    text.len() <= MAX_MEDIA_TYPE_CHARS
        && text.chars().all(|c| c.is_ascii() && !c.is_ascii_control())
        && essence
            .split_once('/')
            .is_some_and(|(kind, subtype)| token(kind) && token(subtype))
}

fn cut(text: &str) -> String {
    text.chars().take(MAX_DETAIL_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::stdio::StdioTransport;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    fn exporter(versions: &[u32]) -> Vec<DeclaredInterface> {
        vec![DeclaredInterface {
            interface: PluginInterface::TelemetryExporter,
            versions: versions.to_vec(),
        }]
    }

    /// A plugin played by the test: each request read is answered with
    /// what `answer` makes of it; `None` leaves it unanswered.
    fn scripted(
        answer: impl Fn(&Value) -> Option<Value> + Send + 'static,
    ) -> (
        StdioTransport<tokio::io::DuplexStream, tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Vec<Value>>,
    ) {
        let (host_out, plugin_in) = tokio::io::duplex(1 << 16);
        let (plugin_out, host_in) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut lines = BufReader::new(plugin_in).lines();
            let mut out = plugin_out;
            while let Ok(Some(line)) = lines.next_line().await {
                let message: Value = serde_json::from_str(&line).unwrap();
                seen.push(message.clone());
                if message.get("id").is_none() {
                    continue;
                }
                if let Some(answer) = answer(&message) {
                    let mut bytes = serde_json::to_vec(&answer).unwrap();
                    bytes.push(b'\n');
                    out.write_all(&bytes).await.unwrap();
                }
            }
            seen
        });
        (StdioTransport::new(host_in, host_out), task)
    }

    fn result(message: &Value, result: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": message["id"], "result": result})
    }

    fn initialize_answer(interfaces: Value) -> impl Fn(&Value) -> Option<Value> + Send {
        move |m: &Value| match m["method"].as_str() {
            Some("initialize") => Some(result(m, json!({"interfaces": interfaces.clone()}))),
            Some("health") => Some(result(m, json!({"healthy": true}))),
            Some("shutdown") => Some(result(m, json!({}))),
            _ => None,
        }
    }

    // The newest version the plugin, its manifest and the host all serve is
    // agreed, and the plugin is told which.
    #[tokio::test]
    async fn the_newest_version_all_three_serve_is_agreed_and_announced() {
        let (transport, plugin) = scripted(initialize_answer(
            json!([{"name": "TELEMETRY_EXPORTER", "versions": [1, 2]}]),
        ));
        let client = PluginClient::connect(transport, &exporter(&[1, 2]))
            .await
            .unwrap();
        assert_eq!(
            client.agreed(),
            &[AgreedInterface {
                interface: PluginInterface::TelemetryExporter,
                version: 1,
            }]
        );
        assert!(client.health().await.unwrap().healthy);
        client.shutdown().await.unwrap();
        drop(client);
        let seen = plugin.await.unwrap();
        assert_eq!(seen[0]["method"], "initialize");
        assert_eq!(
            seen[0]["params"]["interfaces"][0],
            json!({"name": "TELEMETRY_EXPORTER", "versions": [1]})
        );
        assert_eq!(seen[1]["method"], "initialized");
        assert_eq!(
            seen[1]["params"]["interfaces"],
            json!([{"name": "TELEMETRY_EXPORTER", "version": 1}])
        );
    }

    // An unknown major version is refused.
    #[tokio::test]
    async fn a_plugin_that_agrees_no_version_this_host_serves_is_refused() {
        let (transport, _plugin) = scripted(initialize_answer(
            json!([{"name": "TELEMETRY_EXPORTER", "versions": [2]}]),
        ));
        assert_eq!(
            PluginClient::connect(transport, &exporter(&[1, 2]))
                .await
                .unwrap_err(),
            PluginError::NoInterface
        );
    }

    // What runs is what a person reviewed. An interface the manifest does not
    // declare is a malformed answer, not a new interface.
    #[tokio::test]
    async fn an_interface_its_manifest_does_not_declare_is_a_malformed_answer() {
        let (transport, _plugin) = scripted(initialize_answer(json!([
            {"name": "TELEMETRY_EXPORTER", "versions": [1]},
            {"name": "MEMORY_INDEX_BACKEND", "versions": [1]}
        ])));
        assert!(matches!(
            PluginClient::connect(transport, &exporter(&[1])).await,
            Err(PluginError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn answers_that_are_not_the_protocol_are_refused() {
        for interfaces in [
            json!("TELEMETRY_EXPORTER"),
            json!([{"name": "TELEMETRY_EXPORTER"}]),
            json!([{"name": "TELEMETRY_EXPORTER", "versions": ["one"]}]),
            json!([
                {"name": "TELEMETRY_EXPORTER", "versions": [1]},
                {"name": "TELEMETRY_EXPORTER", "versions": [1]}
            ]),
        ] {
            let (transport, _plugin) = scripted(initialize_answer(interfaces.clone()));
            assert!(
                matches!(
                    PluginClient::connect(transport, &exporter(&[1])).await,
                    Err(PluginError::Protocol(_))
                ),
                "{interfaces}"
            );
        }
        let (transport, _plugin) = scripted(initialize_answer(Value::Array(
            (0..=MAX_ANSWERED_INTERFACES)
                .map(|_| json!({"name": "TELEMETRY_EXPORTER", "versions": [1]}))
                .collect(),
        )));
        assert_eq!(
            PluginClient::connect(transport, &exporter(&[1]))
                .await
                .unwrap_err(),
            PluginError::TooLarge("interfaces")
        );
    }

    // A hang past a deadline is a failure, not a wait.
    #[tokio::test(start_paused = true)]
    async fn a_plugin_that_does_not_answer_misses_its_deadline() {
        let (transport, _plugin) = scripted(|_| None);
        assert_eq!(
            PluginClient::connect(transport, &exporter(&[1]))
                .await
                .unwrap_err(),
            PluginError::Timeout
        );

        let (transport, _plugin) = scripted(|m: &Value| match m["method"].as_str() {
            Some("initialize") => Some(result(
                m,
                json!({"interfaces": [{"name": "TELEMETRY_EXPORTER", "versions": [1]}]}),
            )),
            _ => None,
        });
        let client = PluginClient::connect(transport, &exporter(&[1]))
            .await
            .unwrap();
        assert_eq!(client.health().await.unwrap_err(), PluginError::Timeout);
    }

    #[tokio::test]
    async fn a_health_answer_is_read_and_its_detail_cut() {
        let long = "x".repeat(10_000);
        let (transport, _plugin) = scripted(move |m: &Value| match m["method"].as_str() {
            Some("initialize") => Some(result(
                m,
                json!({"interfaces": [{"name": "TELEMETRY_EXPORTER", "versions": [1]}]}),
            )),
            Some("health") => Some(result(m, json!({"healthy": false, "detail": long}))),
            _ => None,
        });
        let client = PluginClient::connect(transport, &exporter(&[1]))
            .await
            .unwrap();
        let health = client.health().await.unwrap();
        assert!(!health.healthy);
        assert_eq!(health.detail.unwrap().len(), MAX_DETAIL_CHARS);
    }

    #[tokio::test]
    async fn a_health_answer_without_its_flag_is_malformed() {
        let (transport, _plugin) = scripted(|m: &Value| match m["method"].as_str() {
            Some("initialize") => Some(result(
                m,
                json!({"interfaces": [{"name": "TELEMETRY_EXPORTER", "versions": [1]}]}),
            )),
            Some("health") => Some(result(m, json!({"ok": true}))),
            _ => None,
        });
        let client = PluginClient::connect(transport, &exporter(&[1]))
            .await
            .unwrap();
        assert!(matches!(
            client.health().await,
            Err(PluginError::Protocol(_))
        ));
    }

    fn exporting(answer: Value) -> impl Fn(&Value) -> Option<Value> + Send {
        move |m: &Value| match m["method"].as_str() {
            Some("initialize") => Some(result(
                m,
                json!({"interfaces": [{"name": "TELEMETRY_EXPORTER", "versions": [1]}]}),
            )),
            Some("export") => Some(result(m, answer.clone())),
            _ => None,
        }
    }

    // The plugin answers the body and its media type, which the host sends; it
    // is given the batch as its parameters.
    #[tokio::test]
    async fn an_export_answers_a_body_and_its_media_type() {
        let (transport, plugin) = scripted(exporting(
            json!({"media_type": "application/json", "body": "eyJvayI6dHJ1ZX0="}),
        ));
        let client = PluginClient::connect(transport, &exporter(&[1]))
            .await
            .unwrap();
        let body = client.export(&json!({"records": [1, 2]})).await.unwrap();
        assert_eq!(body.media_type, "application/json");
        assert_eq!(body.body, b"{\"ok\":true}");
        drop(client);
        let seen = plugin.await.unwrap();
        assert_eq!(seen[2]["method"], "export");
        assert_eq!(seen[2]["params"], json!({"records": [1, 2]}));
    }

    // A body over the bound, a body that is not base64 and a media type that
    // could rewrite a request are each a failure, and nothing of them is sent.
    #[tokio::test]
    async fn an_export_that_is_too_large_or_malformed_is_a_failure() {
        let huge = "A".repeat((MAX_EXPORT_BODY_BYTES / 3 + 2) * 4);
        let cases = [
            (
                json!({"media_type": "application/json", "body": huge}),
                true,
            ),
            (
                json!({"media_type": "application/json", "body": "not base64!"}),
                false,
            ),
            (json!({"media_type": "application/json"}), false),
            (json!({"media_type": "json", "body": ""}), false),
            (
                json!({"media_type": "text/plain\r\nX-Injected: yes", "body": ""}),
                false,
            ),
            (json!({"body": ""}), false),
        ];
        for (answer, too_large) in cases {
            let (transport, _plugin) = scripted(exporting(answer.clone()));
            let client = PluginClient::connect(transport, &exporter(&[1]))
                .await
                .unwrap();
            let error = client.export(&json!({})).await.unwrap_err();
            if too_large {
                assert_eq!(error, PluginError::TooLarge("its body"), "{answer}");
            } else {
                assert!(
                    matches!(error, PluginError::Protocol(_)),
                    "{answer}: {error:?}"
                );
            }
        }
        assert!(is_media_type("application/x-protobuf"));
        assert!(is_media_type("application/json; charset=utf-8"));
    }

    #[tokio::test]
    async fn a_plugin_that_closes_its_output_cannot_be_reached() {
        let (host_out, _plugin_in) = tokio::io::duplex(1024);
        let (plugin_out, host_in) = tokio::io::duplex(1024);
        drop(plugin_out);
        let transport = StdioTransport::new(host_in, host_out);
        let error = PluginClient::connect(transport, &exporter(&[1]))
            .await
            .unwrap_err();
        let PluginError::Transport(detail) = error else {
            panic!("{error:?}");
        };
        assert!(detail.contains("plugin"), "{detail}");
    }
}

//! The MCP gateway's host side.
//!
//! One connection per session and integration, made at its first need: a
//! search that needs its catalog, or a call. On connecting, the catalog is
//! listed and recorded; it is listed again when the server says its tools
//! changed. A remote server's credential is resolved at each request, and
//! only while the `IntegrationSession` holds `secrets.use` for it, which the
//! gateway mints for the session from the binding the integration's
//! configuration names. No model ever holds or sees it.
//!
//! A call's result is external evidence: its text items joined, its structured
//! content kept as JSON, and its images, audio and embedded binary resources
//! stored as artifacts and named. A tool that reports an error has failed,
//! definitely; one that does not answer in time is `UNKNOWN`, and the server is
//! told the call was given up on.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use oath_core::capability::{
    BUILT_IN_CREDENTIAL_RULE, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer,
    GrantLifetime, GrantStatus, GrantSubject, ResourceScope,
};
use oath_core::event::{CapabilityGrantIssued, DomainEvent, NewEvent, StreamRef};
use oath_core::extension::{Extension, IntegrationConfig, IntegrationTransport};
use oath_core::ids::{ArtifactId, ExtensionId, PrincipalId, SessionId};
use oath_core::secret::CredentialResolver;
use oath_core::time::Clock;
use oath_execution::CapabilityError;
use oath_extensions::mcp::http::{HttpClient, HttpTransport};
use oath_extensions::mcp::{CallResult, ContentItem, McpClient, McpError, Transport};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// A connection to one server.
pub type Connection = McpClient<Arc<dyn Transport>>;

/// What a call produced, for the operation that made it.
#[derive(Debug)]
pub struct CallOutcome {
    /// What the agent is shown: bounded by the caller.
    pub observation: String,
    /// The structured content, if any.
    pub structured: Option<serde_json::Value>,
    /// The artifacts its media were stored in.
    pub artifacts: Vec<ArtifactId>,
}

/// The gateway.
pub struct McpGateway {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    artifacts: Arc<dyn ArtifactStore>,
    resolver: Arc<dyn CredentialResolver>,
    http: Option<Arc<dyn HttpClient>>,
    connections: tokio::sync::Mutex<HashMap<(SessionId, ExtensionId), Arc<Connection>>>,
}

impl std::fmt::Debug for McpGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpGateway").finish_non_exhaustive()
    }
}

/// The gateway's own view of a failure: a capability error the operation
/// records.
fn failed(error: &McpError) -> CapabilityError {
    match error {
        McpError::Timeout => CapabilityError::Timeout {
            after_ms: u64::try_from(oath_extensions::mcp::client::CALL_TIMEOUT.as_millis())
                .unwrap_or(u64::MAX),
        },
        other => CapabilityError::ProcessFailed {
            detail: other.to_string(),
        },
    }
}

impl McpGateway {
    /// A gateway reaching remote servers through `http`, when given one, and
    /// resolving credentials with `resolver`.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        artifacts: Arc<dyn ArtifactStore>,
        resolver: Arc<dyn CredentialResolver>,
        http: Option<Arc<dyn HttpClient>>,
    ) -> Self {
        Self {
            db,
            writer,
            clock,
            artifacts,
            resolver,
            http,
            connections: tokio::sync::Mutex::default(),
        }
    }

    /// The session's connection to `extension`'s server, made and its
    /// catalog listed if it has none.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] when the server cannot be reached or
    /// initialized, or the catalog cannot be recorded.
    pub async fn connection(
        &self,
        session_id: SessionId,
        principal_id: PrincipalId,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
    ) -> Result<Arc<Connection>, CapabilityError> {
        let mut connections = self.connections.lock().await;
        if let Some(existing) = connections.get(&(session_id, extension.id)) {
            return Ok(Arc::clone(existing));
        }
        let transport: Arc<dyn Transport> = match config.transport {
            IntegrationTransport::Http => self
                .remote(session_id, principal_id, extension, name, config)
                .map_err(|e| CapabilityError::UnsupportedOperation {
                    detail: e.to_string(),
                })?,
            IntegrationTransport::Stdio => {
                return Err(CapabilityError::UnsupportedOperation {
                    detail: "this host does not start local MCP servers yet".to_owned(),
                });
            }
        };
        let client = McpClient::connect(transport)
            .await
            .map_err(|e| failed(&e))?;
        self.list(extension, &client).await?;
        let client = Arc::new(client);
        connections.insert((session_id, extension.id), Arc::clone(&client));
        Ok(client)
    }

    /// List `client`'s catalog and record it.
    async fn list(
        &self,
        extension: &Extension,
        client: &Connection,
    ) -> Result<(), CapabilityError> {
        let listed = client.list_tools().await.map_err(|e| failed(&e))?;
        oath_extensions::mcp::catalog::record(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            extension,
            client.server(),
            &listed,
        )?;
        Ok(())
    }

    /// The transport to a remote server, with its credential, if its
    /// configuration names one, resolved per request under the session's
    /// `secrets.use`.
    fn remote(
        &self,
        session_id: SessionId,
        principal_id: PrincipalId,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
    ) -> RuntimeResult<Arc<dyn Transport>> {
        let http = self.http.clone().ok_or_else(|| {
            RuntimeError::Configuration("this host reaches no remote server".into())
        })?;
        let url = config
            .url
            .clone()
            .ok_or_else(|| RuntimeError::Configuration("a remote integration has a url".into()))?;
        let credential = match &config.credential {
            None => None,
            Some(binding) => {
                let subject = GrantSubject::IntegrationSession {
                    integration_id: extension.id,
                    session_id,
                };
                self.grant_secrets_use(subject, principal_id, extension.id)?;
                let db = Arc::clone(&self.db);
                let resolver = Arc::clone(&self.resolver);
                let binding = binding.clone();
                let integration = name.to_owned();
                let integration_id = extension.id;
                let supplier: oath_extensions::mcp::http::CredentialSupplier =
                    Arc::new(move || {
                        if !holds_secrets_use(&db, subject, integration_id) {
                            return Err(McpError::Credential(
                                "the session no longer holds secrets.use for this integration"
                                    .into(),
                            ));
                        }
                        oath_execution::credential::resolve_stored(
                            &db,
                            resolver.as_ref(),
                            &binding,
                            &integration,
                        )
                        .map_err(|e| McpError::Credential(e.to_string()))
                    });
                Some((config.header.clone(), supplier))
            }
        };
        Ok(Arc::new(HttpTransport::new(url, http, credential)))
    }

    /// Mint `secrets.use` for `subject`, over its integration, unless it
    /// already holds it.
    fn grant_secrets_use(
        &self,
        subject: GrantSubject,
        principal_id: PrincipalId,
        integration_id: ExtensionId,
    ) -> RuntimeResult<()> {
        if holds_secrets_use(&self.db, subject, integration_id) {
            return Ok(());
        }
        let grant = CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id,
            subject,
            capability: secrets_use(),
            resource_scope: ResourceScope::Integration {
                integration_id,
                tool: None,
            },
            constraints: GrantConstraints::default(),
            issued_by: GrantIssuer::Policy {
                rule_id: BUILT_IN_CREDENTIAL_RULE,
            },
            reason: "the integration's configuration names this credential binding".into(),
            parent_grant_id: None,
            lifetime: GrantLifetime::Session,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.clock.now(),
            expires_at: None,
            consumed_at: None,
            status: GrantStatus::Active,
        };
        self.writer.commit(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                self.clock.now(),
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .principal(principal_id)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
        )?;
        Ok(())
    }

    /// Call `remote_name` on `connection` with `arguments`, within the call
    /// timeout; relist the catalog if the server said it changed.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Timeout`] for a call that did not answer in
    /// time, and [`CapabilityError::ProcessFailed`] for one the server
    /// refused or that reported an error.
    pub async fn call(
        &self,
        connection: &Connection,
        extension: &Extension,
        remote_name: &str,
        arguments: serde_json::Value,
    ) -> Result<CallOutcome, CapabilityError> {
        let result = connection
            .call_tool(
                remote_name,
                arguments,
                oath_extensions::mcp::client::CALL_TIMEOUT,
            )
            .await;
        if connection.take_list_changed()
            && let Err(error) = self.list(extension, connection).await
        {
            tracing::warn!(%error, "an integration's changed catalog could not be listed");
        }
        let result = result.map_err(|e| failed(&e))?;
        self.outcome(result)
    }

    fn outcome(&self, result: CallResult) -> Result<CallOutcome, CapabilityError> {
        let mut lines = Vec::new();
        let mut artifacts = Vec::new();
        for item in result.content {
            match item {
                ContentItem::Text(text) => lines.push(text),
                ContentItem::ResourceLink { uri } => lines.push(format!("[resource {uri}]")),
                ContentItem::Image { data, mime_type } | ContentItem::Audio { data, mime_type } => {
                    let id = self.store(&data, &mime_type)?;
                    lines.push(format!("[{mime_type} stored as artifact {id}]"));
                    artifacts.push(id);
                }
                ContentItem::Resource {
                    uri,
                    mime_type,
                    text,
                    blob,
                } => match (text, blob) {
                    (Some(text), _) => lines.push(format!("[resource {uri}]\n{text}")),
                    (None, Some(blob)) => {
                        let mime = mime_type.unwrap_or_else(|| "application/octet-stream".into());
                        let id = self.store(&blob, &mime)?;
                        lines.push(format!("[resource {uri}, {mime}, stored as artifact {id}]"));
                        artifacts.push(id);
                    }
                    (None, None) => lines.push(format!("[resource {uri}]")),
                },
            }
        }
        if let Some(structured) = &result.structured {
            lines.push(structured.to_string());
        }
        let observation = lines.join("\n");
        if result.is_error {
            return Err(CapabilityError::ProcessFailed {
                detail: format!("the tool reported an error: {observation}"),
            });
        }
        Ok(CallOutcome {
            observation,
            structured: result.structured,
            artifacts,
        })
    }

    fn store(&self, base64: &str, mime_type: &str) -> Result<ArtifactId, CapabilityError> {
        let bytes = decode_base64(base64).ok_or_else(|| CapabilityError::ProcessFailed {
            detail: "the server sent media that is not base64".into(),
        })?;
        let mime: String = mime_type
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(127)
            .collect();
        Ok(self
            .artifacts
            .put(
                &bytes,
                PutRequest::new(oath_core::artifact::ArtifactKind::Blob, mime),
            )?
            .id)
    }

    /// Forget the session's connections, as a session ends.
    pub async fn close_session(&self, session_id: SessionId) {
        self.connections
            .lock()
            .await
            .retain(|(session, _), _| *session != session_id);
    }

    /// How long a server is given to start and initialize. **Provisional.**
    #[must_use]
    pub const fn start_timeout() -> Duration {
        oath_extensions::mcp::client::INITIALIZE_TIMEOUT
    }
}

fn secrets_use() -> oath_core::capability::Capability {
    "secrets.use"
        .parse()
        .expect("secrets.use is a valid capability")
}

/// Whether `subject` holds an active `secrets.use` over `integration_id`.
fn holds_secrets_use(db: &Database, subject: GrantSubject, integration_id: ExtensionId) -> bool {
    let wanted = ResourceScope::Integration {
        integration_id,
        tool: None,
    };
    db.reader()
        .ok()
        .and_then(|reader| grant_repo::list_active_for_subject(&reader, subject).ok())
        .is_some_and(|grants| {
            grants.iter().any(|g| {
                g.capability == secrets_use()
                    && g.status == GrantStatus::Active
                    && g.resource_scope.contains(&wanted)
            })
        })
}

/// Standard base64, padded, strictly: anything else is `None`. Media from a
/// server is decoded before it is stored, never kept as text.
#[must_use]
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let last = i == bytes.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0_u32;
        for (j, c) in chunk.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { value(*c)? };
            n = (n << 6) | v;
        }
        let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&decoded[..3 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_decoded_strictly() {
        assert_eq!(decode_base64("aGk=").unwrap(), b"hi");
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVsbG8h").unwrap(), b"hello!");
        assert_eq!(decode_base64("").unwrap(), b"");
        for bad in ["aGk", "a=Gk", "aG!k", "a===", "aGk=aGk="] {
            assert!(decode_base64(bad).is_none(), "{bad}");
        }
    }
}

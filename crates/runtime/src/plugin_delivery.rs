//! A telemetry exporter's delivery.
//!
//! At least once, from a watermark over the ledger: a batch is read after
//! the plugin's watermark in `projection_offsets`, projected at the
//! visibility its run's grant allows now ([`crate::plugins::trace_visibility`]),
//! rendered by the plugin, and sent by the host to the destination
//! `plugins.toml` names, with the credential its binding resolves; the
//! watermark moves past the batch only once the destination accepts it. A
//! crash, a refusal or a host's restart between a send and its watermark
//! sends the batch again, and none is ever skipped. Nothing here writes to
//! the ledger: the watermark is the record of what was delivered.
//!
//! A plugin's watermark starts at its first enabling, so what happened
//! before a person first let it see the trace is never given to it; a
//! period it was disabled is given to it when it is enabled again, under
//! the visibility its new grant allows, so nothing is lost.
//!
//! A send that fails is tried again after a delay that grows, and the same
//! rendered body is sent, so the plugin is not asked again. A batch rendered
//! at a visibility the grant no longer allows is dropped unsent and read
//! again at the new one.

use std::sync::Arc;
use std::time::Duration;

use oath_core::event::GlobalSeq;
use oath_core::extension::Extension;
use oath_core::ids::{AgentId, ExtensionId, PluginInstanceId};
use oath_core::plugin::ExportVisibility;
use oath_core::time::Timestamp;
use oath_execution::credential::CredentialResolver;
use oath_extensions::ExtensionDirectories;
use oath_extensions::destination::Destination;
use oath_extensions::http::HttpClient;
use oath_extensions::mcp::transport::Transport;
use oath_extensions::plugin_rpc::{ExportBody, PluginClient, PluginError};
use oath_store::repository::{
    agent as agent_repo, inference as inference_repo, operation as operation_repo,
    process as process_repo, projection, session as session_repo,
};
use oath_store::{Database, EventQuery, EventStore, EventWriter, SqliteEventStore};
use oath_telemetry::export::{SpanKind, SpanLookup, project_batch};

/// How long one send may take. **Provisional**: a collector answers in
/// well under a second; ten allows a slow link, and a stop waits for no
/// longer than this behind a send.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// What a host delivers with: where it reads destinations, how it resolves
/// their credentials, and how it reaches them.
#[derive(Debug, Clone)]
pub struct Delivery {
    /// The system's and the person's configuration directories, whose
    /// `plugins.toml` names destinations; a project's is never read.
    pub directories: ExtensionDirectories,
    /// Resolves a destination's credential binding.
    pub resolver: Arc<dyn CredentialResolver>,
    /// Reaches destinations; `None` when the host has no certificate store,
    /// and then nothing is sent.
    pub http: Option<Arc<dyn HttpClient>>,
}

/// How a delivery is paced. Every number is **provisional**, and says why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryPacing {
    /// How often the ledger is read for more: two seconds keeps a
    /// collector a few seconds behind the host at the cost of one indexed
    /// read when nothing has happened.
    pub interval: Duration,
    /// The most events in a batch: a few hundred records render to tens of
    /// kilobytes, well inside a plugin's body bound.
    pub batch_events: u32,
    /// The delay before a failed send is tried again: a second.
    pub first_send_delay: Duration,
    /// The longest delay between tries: a minute, so a collector that comes
    /// back is used again within one.
    pub max_send_delay: Duration,
    /// How many failed sends in a row mark the run `UNHEALTHY`: five, past a
    /// blip and well before a person would notice a gap.
    pub failures_before_unhealthy: u32,
}

impl Default for DeliveryPacing {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(2),
            batch_events: 256,
            first_send_delay: Duration::from_secs(1),
            max_send_delay: Duration::from_secs(60),
            failures_before_unhealthy: 5,
        }
    }
}

/// The projector name a plugin's watermark is kept under.
#[must_use]
pub fn projector_of(plugin: ExtensionId) -> String {
    format!("plugin-export:{plugin}")
}

/// What one turn of a delivery did.
#[derive(Debug)]
pub(crate) enum Tick {
    /// Nothing was due.
    Idle,
    /// A batch was accepted, and the watermark moved.
    Delivered,
    /// The plugin failed to render a batch: a failure of the plugin's.
    PluginFailed(PluginError),
    /// A send failed, the `failures`th in a row.
    SendFailed {
        /// How many in a row.
        failures: u32,
        /// Why, in the host's words.
        error: String,
    },
    /// No rule lets the run read its trace now; nothing was read or sent.
    Withheld,
}

/// A batch rendered and not yet accepted.
#[derive(Debug)]
struct Pending {
    body: ExportBody,
    through: GlobalSeq,
    visibility: ExportVisibility,
}

/// One run's delivery.
#[derive(Debug)]
pub(crate) struct Deliverer {
    plugin: String,
    projector: String,
    extension_id: ExtensionId,
    destination: Option<Destination>,
    pending: Option<Pending>,
    failures: u32,
    delay: Duration,
    next_send: tokio::time::Instant,
    pacing: DeliveryPacing,
}

impl Deliverer {
    /// The delivery of `extension`'s run, to the destination `delivery`'s
    /// configuration names for it now.
    pub(crate) fn new(extension: &Extension, delivery: &Delivery, pacing: DeliveryPacing) -> Self {
        let plugin = extension.identity.name.clone();
        let destinations = oath_extensions::destination::load(&delivery.directories);
        if let Some((_, refusal)) = destinations
            .refused
            .iter()
            .find(|(name, _)| *name == plugin)
        {
            tracing::warn!(%plugin, %refusal, "a plugin's destination is refused");
        }
        let destination = destinations.of(&plugin).cloned();
        if destination.is_none() {
            tracing::warn!(%plugin,
                "no destination is configured for the plugin in plugins.toml, so nothing is sent");
        }
        Self {
            plugin,
            projector: projector_of(extension.id),
            extension_id: extension.id,
            destination,
            pending: None,
            failures: 0,
            delay: pacing.first_send_delay,
            next_send: tokio::time::Instant::now(),
            pacing,
        }
    }

    /// Whether anything is ever sent.
    pub(crate) fn has_destination(&self) -> bool {
        self.destination.is_some()
    }

    /// Deliver what is due: render the next batch if none is waiting and
    /// `render` is true, then send the waiting one if its delay has passed.
    pub(crate) async fn tick<T: Transport>(
        &mut self,
        db: &Database,
        writer: &EventWriter,
        delivery: &Delivery,
        instance_id: PluginInstanceId,
        client: &PluginClient<T>,
        render: bool,
    ) -> Tick {
        let Some(destination) = self.destination.clone() else {
            return Tick::Idle;
        };
        // The grant is asked before every batch.
        let visibility = match crate::plugins::trace_visibility(db, instance_id) {
            Ok(Some(visibility)) => visibility,
            Ok(None) => return Tick::Withheld,
            Err(error) => {
                tracing::warn!(%error, "a plugin's grant could not be read");
                return Tick::Idle;
            }
        };
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.visibility != visibility)
        {
            self.pending = None;
        }
        if self.pending.is_none() {
            if !render {
                return Tick::Idle;
            }
            match self.render(db, writer, client, visibility).await {
                Ok(Some(pending)) => self.pending = Some(pending),
                Ok(None) => return Tick::Idle,
                Err(Some(error)) => return Tick::PluginFailed(error),
                Err(None) => return Tick::Idle,
            }
        }
        if tokio::time::Instant::now() < self.next_send {
            return Tick::Idle;
        }
        let pending = self.pending.as_ref().expect("a batch is waiting");
        match self.send(db, delivery, &destination, &pending.body).await {
            Ok(()) => {
                // Accepted by its destination, and the watermark not moved.
                oath_core::failpoint!("delivery.sent");
                let through = pending.through;
                self.pending = None;
                self.failures = 0;
                self.delay = self.pacing.first_send_delay;
                if let Err(error) = writer.advance_projection(&self.projector, through) {
                    // Sent and not marked: it is sent again, which at least
                    // once allows.
                    tracing::warn!(%error, "a plugin's watermark could not be moved");
                }
                Tick::Delivered
            }
            Err(error) => {
                self.failures += 1;
                self.next_send = tokio::time::Instant::now() + self.delay;
                self.delay = (self.delay * 2).min(self.pacing.max_send_delay);
                Tick::SendFailed {
                    failures: self.failures,
                    error,
                }
            }
        }
    }

    /// The next batch after the watermark, rendered by the plugin, or
    /// `None` when there is nothing new. `Err(Some)` is the plugin's
    /// failure; `Err(None)` the store's, logged.
    async fn render<T: Transport>(
        &self,
        db: &Database,
        writer: &EventWriter,
        client: &PluginClient<T>,
        visibility: ExportVisibility,
    ) -> Result<Option<Pending>, Option<PluginError>> {
        let store_failed = |error: oath_store::StoreError| {
            tracing::warn!(%error, "a plugin's batch could not be read");
            None
        };
        let after = self.watermark(db, writer).map_err(store_failed)?;
        let events = SqliteEventStore::from_writer(writer)
            .read(&EventQuery::after(after).limit(self.pacing.batch_events))
            .map_err(store_failed)?;
        let Some(last) = events.last() else {
            return Ok(None);
        };
        let through = last.global_seq;
        let batch = project_batch(&events, after.get(), visibility, &StoreLookup { db });
        let body = client.export(&batch).await.map_err(Some)?;
        Ok(Some(Pending {
            body,
            through,
            visibility,
        }))
    }

    /// Where delivery resumes: the watermark, else the plugin's first
    /// enabling.
    fn watermark(&self, db: &Database, writer: &EventWriter) -> oath_store::StoreResult<GlobalSeq> {
        if let Some(offset) = projection::get_offset(&db.reader()?, &self.projector)? {
            return Ok(offset.last_global_seq);
        }
        let enabled = SqliteEventStore::from_writer(writer)
            .read(&EventQuery::for_stream(
                oath_core::event::StreamRef::extension(self.extension_id),
            ))?
            .into_iter()
            .find(|e| {
                matches!(
                    e.payload,
                    oath_core::event::DomainEvent::ExtensionEnabled(_)
                )
            })
            .map_or(GlobalSeq::new(0), |e| e.global_seq);
        Ok(enabled)
    }

    /// POST `body` to `destination`, with its credential if it names one.
    /// The error names no credential and quotes no response.
    async fn send(
        &self,
        db: &Database,
        delivery: &Delivery,
        destination: &Destination,
        body: &ExportBody,
    ) -> Result<(), String> {
        let http = delivery
            .http
            .clone()
            .ok_or_else(|| "this host reaches no destination".to_owned())?;
        let mut headers = vec![("content-type".to_owned(), body.media_type.clone())];
        if let Some(binding) = &destination.credential {
            let secret = oath_execution::credential::resolve_stored(
                db,
                delivery.resolver.as_ref(),
                binding,
                &oath_core::plugin::plugin_binding_target(&self.plugin),
            )
            .map_err(|_| format!("its credential binding `{binding}` could not be used"))?;
            headers.push(match &destination.header {
                Some(header) => (header.clone(), secret.expose_to_send().to_owned()),
                None => (
                    "authorization".to_owned(),
                    format!("Bearer {}", secret.expose_to_send()),
                ),
            });
        }
        let reply = tokio::time::timeout(
            SEND_TIMEOUT,
            http.post(&destination.url, headers, body.body.clone()),
        )
        .await
        .map_err(|_| "its destination did not answer in time".to_owned())?
        .map_err(|_| "its destination could not be reached".to_owned())?;
        if (200..300).contains(&reply.status) {
            Ok(())
        } else {
            Err(format!("its destination answered {}", reply.status))
        }
    }
}

/// What the store knows of a span that its end event does not.
struct StoreLookup<'a> {
    db: &'a Database,
}

impl SpanLookup for StoreLookup<'_> {
    fn started_at(&self, kind: SpanKind, span_id: &str) -> Option<Timestamp> {
        let reader = self.db.reader().ok()?;
        match kind {
            SpanKind::Session => session_repo::get(&reader, span_id.parse().ok()?)
                .ok()?
                .map(|s| s.created_at),
            SpanKind::Turn => session_repo::get_turn(&reader, span_id.parse().ok()?)
                .ok()?
                .map(|t| t.started_at),
            SpanKind::Agent => agent_repo::get_agent(&reader, span_id.parse().ok()?)
                .ok()?
                .map(|a| a.created_at),
            SpanKind::Inference => inference_repo::get_invocation(&reader, span_id.parse().ok()?)
                .ok()?
                .map(|i| i.started_at),
            SpanKind::Operation => operation_repo::get(&reader, span_id.parse().ok()?)
                .ok()?
                .and_then(|o| o.started_at.or(Some(o.requested_at))),
            SpanKind::Process => process_repo::get(&reader, span_id.parse().ok()?)
                .ok()?
                .map(|p| p.started_at),
            SpanKind::ContextCompile | SpanKind::Publish => None,
        }
    }

    fn is_child_agent(&self, agent: AgentId) -> bool {
        self.db
            .reader()
            .ok()
            .and_then(|reader| agent_repo::get_agent(&reader, agent).ok().flatten())
            .is_some_and(|a| a.lineage.parent_agent_id.is_some())
    }
}

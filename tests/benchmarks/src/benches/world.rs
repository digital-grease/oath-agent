//! Fixtures several benchmarks share: a host's records for a process to run
//! under, and a daemon on a socket with clients to talk to it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::time::{Clock, SystemClock};
use oath_daemon::{Daemon, DaemonConfig, Shutdown};
use oath_execution::{BubblewrapBackend, CapabilityContext, ProcessSupervisor};
use oath_protocol::client::{Client, EventStream};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCreateParams, SessionPromptParams,
};
use oath_protocol::transport::Endpoint;
use oath_runtime::{InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventWriter};

use crate::{BenchError, BenchResult};

/// A scripted model answering `turns` times, each a single short answer.
pub(super) fn answers(turns: usize) -> String {
    let turn = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": "an answer" }]
    });
    serde_json::json!({ "turns": vec![turn; turns.max(1)] }).to_string()
}

/// A host's records, a session with its agent and workspace, and a
/// supervisor that runs sandboxed processes under them.
pub(super) struct World {
    pub db: Arc<Database>,
    pub writer: Arc<EventWriter>,
    pub artifacts: Arc<dyn ArtifactStore>,
    pub clock: Arc<dyn Clock>,
    pub supervisor: ProcessSupervisor,
    pub context: CapabilityContext,
    pub workspace: PathBuf,
    _runtime: InProcessSessionRuntime,
}

impl World {
    /// A world in `dir`.
    pub(super) fn new(dir: &Path, rt: &tokio::runtime::Runtime) -> BenchResult<Self> {
        let fail =
            |what: &'static str| move |e: oath_store::StoreError| BenchError::from_cause(what, e);
        let workspace = super::directory(&dir.join("workspace"))?;
        let db = Arc::new(
            Database::open(DatabaseConfig::new(dir.join("state.db"))).map_err(fail("a store"))?,
        );
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(dir.join("artifacts"), Arc::clone(&db), Arc::clone(&clock))
                .map_err(fail("an artifact store"))?,
        );
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            Arc::clone(&clock),
            RuntimeConfig::new(&workspace, ModelSource::Scripted { script: answers(1) })
                .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests()),
        )
        .map_err(|e| BenchError::from_cause("a runtime", e))?;
        let session_id = rt
            .block_on(runtime.create_session("benchmark"))
            .map_err(|e| BenchError::from_cause("a session", e))?;
        let reader = db.reader().map_err(fail("a reader"))?;
        let session = oath_store::repository::session::get(&reader, session_id)
            .map_err(fail("the session"))?
            .ok_or_else(|| BenchError("the session was not recorded".to_owned()))?;
        let agent_id = session
            .root_agent_id
            .ok_or_else(|| BenchError("the session has no agent".to_owned()))?;
        let agent = oath_store::repository::agent::get_agent(&reader, agent_id)
            .map_err(fail("the agent"))?
            .ok_or_else(|| BenchError("the agent was not recorded".to_owned()))?;
        let context = CapabilityContext {
            principal_id: session.principal_id,
            agent_id,
            task_id: session
                .current_task_id
                .ok_or_else(|| BenchError("the session has no task".to_owned()))?,
            session_id,
            workspace_id: agent
                .workspace_id
                .ok_or_else(|| BenchError("the agent has no workspace".to_owned()))?,
            operation: None,
        };
        let supervisor = ProcessSupervisor::new(
            Arc::new(BubblewrapBackend::locate()),
            Arc::clone(&writer),
            Arc::clone(&clock),
            Arc::clone(&artifacts),
        );
        Ok(Self {
            db,
            writer,
            artifacts,
            clock,
            supervisor,
            context,
            workspace,
            _runtime: runtime,
        })
    }
}

/// A daemon serving a socket, driven by a scripted model.
pub(super) struct Served {
    pub endpoint: Endpoint,
    shutdown: Shutdown,
    server: tokio::task::JoinHandle<()>,
}

impl Served {
    /// A daemon over `dir`, its sessions answered by `script`.
    pub(super) async fn start(dir: &Path, script: &str) -> BenchResult<Self> {
        let data = super::directory(&dir.join("data"))?;
        let workspace = super::directory(&dir.join("workspace"))?;
        // A short socket path: a Unix socket address is capped near 108
        // bytes.
        let endpoint = Endpoint::unix(dir.join("s"));
        let runtime = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: script.to_owned(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests());
        let config = DaemonConfig::new(endpoint.clone(), data, runtime);
        let daemon: Arc<Daemon> =
            Daemon::open(&config).map_err(|e| BenchError::from_cause("the daemon", e))?;
        let shutdown = Shutdown::new();
        let listener = oath_protocol::transport::listen(&config.endpoint)
            .map_err(|e| BenchError::from_cause("the socket", e))?;
        let stopping = shutdown.clone();
        let server = tokio::spawn(async move {
            let _ = daemon.serve_on(listener, stopping).await;
        });
        Ok(Self {
            endpoint,
            shutdown,
            server,
        })
    }

    /// A client, negotiated.
    pub(super) async fn client(&self) -> BenchResult<(Client, EventStream)> {
        Client::connect(&self.endpoint, "oath-bench", Vec::new())
            .await
            .map_err(|e| BenchError::from_cause("a client", e))
    }

    /// Stop the daemon and wait for it.
    pub(super) async fn stop(self) {
        self.shutdown.trigger();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(20), self.server).await;
    }
}

/// A new session.
pub(super) async fn create(client: &Client) -> BenchResult<oath_core::ids::SessionId> {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "benchmark".to_owned(),
            workspace: None,
        }))
        .await
        .map_err(|e| BenchError::from_cause("creating a session", e))?
    {
        Response::SessionCreate(result) => Ok(result.session.session_id),
        other => Err(BenchError(format!("creating a session answered {other:?}"))),
    }
}

/// Attach to `session` from its start.
pub(super) async fn attach(client: &Client, session: oath_core::ids::SessionId) -> BenchResult<()> {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: session,
            cursor: None,
        }))
        .await
        .map_err(|e| BenchError::from_cause("attaching", e))?
    {
        Response::SessionAttach(_) => Ok(()),
        other => Err(BenchError(format!("attaching answered {other:?}"))),
    }
}

/// Prompt `session`.
pub(super) async fn prompt(client: &Client, session: oath_core::ids::SessionId) -> BenchResult<()> {
    match client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id: session,
            text: "go on".to_owned(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .map_err(|e| BenchError::from_cause("prompting", e))?
    {
        Response::SessionPrompt(_) => Ok(()),
        other => Err(BenchError(format!("prompting answered {other:?}"))),
    }
}

/// The next frame on `events`, within twenty seconds.
pub(super) async fn next(
    events: &mut EventStream,
) -> BenchResult<oath_protocol::envelope::EventFrame> {
    tokio::time::timeout(std::time::Duration::from_secs(20), events.next())
        .await
        .map_err(|_| BenchError("no frame arrived within twenty seconds".to_owned()))?
        .ok_or_else(|| BenchError("the event stream closed".to_owned()))
}

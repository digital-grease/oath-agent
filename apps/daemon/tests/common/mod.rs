//! A daemon on a socket, and the pieces a test needs to talk to it.
//!
//! Every test here runs the real transport: a real Unix socket, real framing,
//! and the real dispatch path. The design asks for contract tests over connect,
//! attach, replay and disconnect, and a harness that shortcut the socket would
//! test something else.

// A test support module is compiled into each test binary that includes it, so
// items only one of them uses look dead and public items look unreachable from
// the others.
#![allow(
    dead_code,
    unreachable_pub,
    reason = "each test binary uses a different part of this module"
)]

use std::path::PathBuf;
use std::sync::Arc;

use oath_daemon::{Daemon, DaemonConfig, Shutdown};
use oath_protocol::client::{Client, EventStream};
use oath_protocol::envelope::{CommandEnvelope, ProtocolVersion, ResponseEnvelope};
use oath_protocol::transport::{Endpoint, FrameReader, FrameWriter, connect};
use oath_runtime::{ModelSource, RuntimeConfig, tool_capabilities};

/// A temporary directory removed whole when dropped, read-only trees under
/// it included: a `SNAPSHOT_RO` view the host made, or a directory a sandboxed
/// process made unreadable, cannot have its entries removed, and `tempfile`
/// says nothing when its removal fails, so every directory under it is made
/// writable again first, through the host's own handle walk
/// (`oath_execution::isolation::make_removable`), which follows no link out of
/// it. This binary's one helper for it.
#[derive(Debug)]
pub struct Scratch(Option<tempfile::TempDir>);

impl Scratch {
    pub fn path(&self) -> &std::path::Path {
        self.0.as_ref().expect("held until dropped").path()
    }
}

impl AsRef<std::path::Path> for Scratch {
    fn as_ref(&self) -> &std::path::Path {
        self.path()
    }
}

/// A [`Scratch`] in the system's temporary directory, as
/// `tempfile::tempdir` makes one: what every fixture of this binary makes
/// its directory with.
pub fn tempdir() -> std::io::Result<Scratch> {
    tempfile::tempdir().map(|dir| Scratch(Some(dir)))
}

/// A [`Scratch`] in `dir`, as `tempfile::tempdir_in` makes one.
///
/// # Errors
///
/// When the directory cannot be made.
pub fn tempdir_in(dir: impl AsRef<std::path::Path>) -> std::io::Result<Scratch> {
    tempfile::tempdir_in(dir).map(|made| Scratch(Some(made)))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        use std::io::Write as _;
        let Some(dir) = self.0.take() else { return };
        let path = dir.path().to_owned();
        if let Err(error) = oath_execution::isolation::make_removable(&path) {
            let _ = writeln!(
                std::io::stderr(),
                "{} could not be made writable to remove: {error}",
                path.display()
            );
        }
        if let Err(error) = dir.close() {
            let _ = writeln!(
                std::io::stderr(),
                "{} was not removed whole: {error}",
                path.display()
            );
        }
    }
}

/// A model script with enough turns for any test here.
///
/// Each turn answers and stops, so one prompt is one model call and one durable
/// assistant message. Nothing in these tests is about what a model says.
pub const ANSWERS: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "first answer" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "second answer" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "third answer" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "fourth answer" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "fifth answer" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "sixth answer" }] }
  ]
}"#;

/// A running daemon with its own data directory and socket.
pub struct Harness {
    dir: Scratch,
    pub endpoint: Endpoint,
    pub shutdown: Shutdown,
    pub daemon: Arc<Daemon>,
    server: tokio::task::JoinHandle<()>,
    /// Whether its sessions' folders' project policy files are read.
    projects: bool,
    /// Whether it runs Python, in the managed runtime every test shares.
    python: bool,
}

impl Harness {
    /// Start a daemon serving a Unix socket in a temporary directory.
    pub async fn start() -> Self {
        Self::start_with(ANSWERS).await
    }

    /// Start a daemon whose live-event buffer is `live_buffer` frames.
    ///
    /// A small buffer is how a test reaches the path a slow client takes: the
    /// bus drops for a subscriber that falls behind, and the host reads the gap
    /// back from the ledger.
    pub async fn start_with_buffer(live_buffer: usize) -> Self {
        Self::build(ANSWERS, live_buffer).await
    }

    /// Start a daemon whose sessions are driven by `script`.
    pub async fn start_with(script: &str) -> Self {
        Self::build(script, 256).await
    }

    async fn build(script: &str, live_buffer: usize) -> Self {
        Self::build_in(tempdir().expect("temp dir"), script, live_buffer).await
    }

    /// Start a daemon that reads each session's folder's project policy
    /// files and extensions, as `oath daemon run` does, and no system's or
    /// person's.
    pub async fn start_reading_projects(script: &str) -> Self {
        Self::build_options(
            tempdir().expect("temp dir"),
            script,
            256,
            None,
            None,
            true,
            false,
        )
        .await
    }

    /// Start a daemon that runs Python, in the managed runtime every test in
    /// the workspace shares, driven by `script` (what an execution displays
    /// reaches a client).
    pub async fn start_with_python(script: &str) -> Self {
        Self::build_options(
            tempdir().expect("temp dir"),
            script,
            256,
            None,
            None,
            false,
            true,
        )
        .await
    }

    /// Start a daemon that consolidates a session once it has gone `idle`
    /// without work.
    pub async fn start_with_idle(idle: std::time::Duration) -> Self {
        Self::build_configured(tempdir().expect("temp dir"), ANSWERS, 256, Some(idle), None).await
    }

    /// Start a daemon that sweeps the stored grants every `every` while it
    /// serves.
    pub async fn start_with_grant_sweep(every: std::time::Duration) -> Self {
        Self::build_configured(
            tempdir().expect("temp dir"),
            ANSWERS,
            256,
            None,
            Some(every),
        )
        .await
    }

    /// Start a daemon whose integrations are configured in `config`, as a
    /// person's user configuration, and whose MCP sessions are `sessions`,
    /// never the person's, driven by `script`; its root agent reads the
    /// catalog (a call that needs a sign-in).
    pub async fn start_with_integrations(
        script: &str,
        config: PathBuf,
        sessions: oath_runtime::mcp_sign_in::McpSessions,
    ) -> Self {
        Self::start_with_integrations_granting(script, config, sessions, &[]).await
    }

    /// As [`Self::start_with_integrations`], its root also granted `extra`
    /// (the items a delegation hands a child).
    #[allow(dead_code)]
    pub async fn start_with_integrations_granting(
        script: &str,
        config: PathBuf,
        sessions: oath_runtime::mcp_sign_in::McpSessions,
        extra: &[&str],
    ) -> Self {
        let dir = tempdir().expect("temp dir");
        Self::build_with_integrations(dir, script, config, sessions, extra, false).await
    }

    /// As [`Self::start_with_integrations`], running Python too, in the
    /// managed runtime every test shares (a call from code that needs a
    /// sign-in).
    #[allow(dead_code)]
    pub async fn start_with_integrations_and_python(
        script: &str,
        config: PathBuf,
        sessions: oath_runtime::mcp_sign_in::McpSessions,
    ) -> Self {
        let dir = tempdir().expect("temp dir");
        Self::build_with_integrations(dir, script, config, sessions, &[], true).await
    }

    /// Stop this daemon and start another over the same data directory and
    /// workspace, its integrations configured in `config` and its MCP
    /// sessions `sessions`, as a host restart does (the extensions and MCP
    /// acceptance: a taint and a sign-in across a restart).
    #[allow(dead_code)]
    pub async fn restart_with_integrations(
        self,
        script: &str,
        config: PathBuf,
        sessions: oath_runtime::mcp_sign_in::McpSessions,
        extra: &[&str],
    ) -> Self {
        self.shutdown.trigger();
        tokio::time::timeout(std::time::Duration::from_secs(20), self.server)
            .await
            .expect("the daemon wound down when it was asked to")
            .expect("the server task did not panic");
        drop(self.daemon);
        let python = self.python;
        Self::build_with_integrations(self.dir, script, config, sessions, extra, python).await
    }

    async fn build_with_integrations(
        dir: Scratch,
        script: &str,
        config: PathBuf,
        sessions: oath_runtime::mcp_sign_in::McpSessions,
        extra: &[&str],
        python: bool,
    ) -> Self {
        let data_dir = dir.path().join("data");
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let endpoint = Endpoint::unix(dir.path().join("s"));
        let mut runtime = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: script.to_owned(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(
            tool_capabilities()
                .into_iter()
                .chain(["integration.catalog.read"])
                .chain(extra.iter().copied())
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
        .expect("runtime config")
        .with_state_dir(&data_dir)
        .with_mcp_sessions(sessions);
        if python {
            let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
            oath_runtime::python::install(&data)
                .expect("the managed Python runtime provisions (needs uv, and the network once)");
            runtime = runtime.with_python(data);
        }
        runtime.extension_directories = oath_runtime::extensions::ExtensionDirectories {
            system: None,
            user: Some(config),
            project: false,
        };
        let mut daemon_config = DaemonConfig::new(endpoint.clone(), data_dir, runtime);
        daemon_config.mining = None;
        let daemon = Daemon::open(&daemon_config).expect("open the daemon");
        let shutdown = Shutdown::new();
        let listener =
            oath_protocol::transport::listen(&daemon_config.endpoint).expect("bind the socket");
        let serving = Arc::clone(&daemon);
        let stopping = shutdown.clone();
        let server = tokio::spawn(async move {
            serving
                .serve_on(listener, stopping)
                .await
                .expect("serve the client protocol");
        });
        Self {
            dir,
            endpoint,
            shutdown,
            daemon,
            server,
            projects: false,
            python,
        }
    }

    /// Stop this daemon and start another over the same data directory and
    /// workspace, as a host restart does, driven by `script`.
    pub async fn restart_with(self, script: &str) -> Self {
        self.shutdown.trigger();
        tokio::time::timeout(std::time::Duration::from_secs(20), self.server)
            .await
            .expect("the daemon wound down when it was asked to")
            .expect("the server task did not panic");
        drop(self.daemon);
        Self::build_options(
            self.dir,
            script,
            256,
            None,
            None,
            self.projects,
            self.python,
        )
        .await
    }

    /// Stop this daemon, run `between` while no daemon serves, then start
    /// another over the same directory, driven by `script`.
    pub async fn restart_after(self, script: &str, between: impl FnOnce()) -> Self {
        self.shutdown.trigger();
        tokio::time::timeout(std::time::Duration::from_secs(20), self.server)
            .await
            .expect("the daemon wound down when it was asked to")
            .expect("the server task did not panic");
        drop(self.daemon);
        between();
        Self::build_options(
            self.dir,
            script,
            256,
            None,
            None,
            self.projects,
            self.python,
        )
        .await
    }

    /// Start a daemon whose root turns take restore points, as `oath daemon
    /// run` does with `[undo]` on, driven by `script`: bounds, but no tick of
    /// the clock and no floor of free space, so a test's scans read what each
    /// turn changed whatever the disk holds.
    pub async fn start_with_undo(script: &str) -> Self {
        let dir = tempdir().expect("temp dir");
        let data_dir = dir.path().join("data");
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let endpoint = Endpoint::unix(dir.path().join("s"));
        let settings = oath_runtime::restore_points::UndoSettings {
            bounds: oath_execution::isolation::restore::ScanBounds {
                tick: std::time::Duration::ZERO,
                disk_floor: 0,
                ..oath_execution::isolation::restore::ScanBounds::HOST
            },
            ..oath_runtime::restore_points::UndoSettings::host()
        };
        let runtime = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: script.to_owned(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .expect("runtime config")
        .with_state_dir(&data_dir)
        .with_undo(settings);
        let mut config = DaemonConfig::new(endpoint.clone(), data_dir, runtime);
        config.mining = None;
        let daemon = Daemon::open(&config).expect("open the daemon");
        let shutdown = Shutdown::new();
        let listener = oath_protocol::transport::listen(&config.endpoint).expect("bind the socket");
        let serving = Arc::clone(&daemon);
        let stopping = shutdown.clone();
        let server = tokio::spawn(async move {
            serving
                .serve_on(listener, stopping)
                .await
                .expect("serve the client protocol");
        });
        Self {
            dir,
            endpoint,
            shutdown,
            daemon,
            server,
            projects: false,
            python: false,
        }
    }

    /// Start a daemon over `dir`, whose `data` directory a test prepared,
    /// driven by `script`.
    pub async fn start_over(dir: Scratch, script: &str) -> Self {
        Self::build_in(dir, script, 256).await
    }

    async fn build_in(dir: Scratch, script: &str, live_buffer: usize) -> Self {
        // Never consolidated for being idle, and its grants swept only at
        // start, unless a test asks: background work would add events a test
        // counting them does not expect.
        Self::build_configured(dir, script, live_buffer, None, None).await
    }

    async fn build_configured(
        dir: Scratch,
        script: &str,
        live_buffer: usize,
        idle: Option<std::time::Duration>,
        grant_sweep: Option<std::time::Duration>,
    ) -> Self {
        Self::build_options(dir, script, live_buffer, idle, grant_sweep, false, false).await
    }

    async fn build_options(
        dir: Scratch,
        script: &str,
        live_buffer: usize,
        idle: Option<std::time::Duration>,
        grant_sweep: Option<std::time::Duration>,
        projects: bool,
        python: bool,
    ) -> Self {
        let data_dir = dir.path().join("data");
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();

        // A short socket path: a Unix socket address is capped near 108 bytes,
        // and a temp directory plus a long name can pass it.
        let endpoint = Endpoint::unix(dir.path().join("s"));
        let runtime = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: script.to_owned(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(
            tool_capabilities()
                .into_iter()
                // A daemon reading projects reads their skills too, which
                // the root agent may take up.
                .chain(
                    projects
                        .then_some(["integration.catalog.read", "integration.skill.read"])
                        .into_iter()
                        .flatten(),
                )
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
        .expect("runtime config")
        // As `oath daemon run` configures it: views for child agents live
        // beside the host's other state.
        .with_state_dir(&data_dir);
        let mut runtime = if python {
            let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
            oath_runtime::python::install(&data)
                .expect("the managed Python runtime provisions (needs uv, and the network once)");
            runtime.with_python(data)
        } else {
            runtime
        };
        if projects {
            runtime.policy_directories = oath_runtime::policy_files::PolicyDirectories {
                system: None,
                user: None,
                project: true,
            };
            runtime.extension_directories = oath_runtime::extensions::ExtensionDirectories {
                system: None,
                user: None,
                project: true,
            };
        }

        let mut config = DaemonConfig::new(endpoint.clone(), data_dir, runtime);
        config.live_buffer = live_buffer;
        config.idle_consolidation = idle;
        config.grant_sweep = grant_sweep;
        // Never mined against the host's own evaluation configuration: a
        // test that mines says so.
        config.mining = None;
        let daemon = Daemon::open(&config).expect("open the daemon");
        let shutdown = Shutdown::new();

        let listener = oath_protocol::transport::listen(&config.endpoint).expect("bind the socket");
        let serving = Arc::clone(&daemon);
        let stopping = shutdown.clone();
        let server = tokio::spawn(async move {
            serving
                .serve_on(listener, stopping)
                .await
                .expect("serve the client protocol");
        });

        Self {
            dir,
            endpoint,
            shutdown,
            daemon,
            server,
            projects,
            python,
        }
    }

    /// The data directory this daemon uses.
    pub fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    /// The workspace its sessions work in.
    pub fn workspace(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    /// Connect a client and negotiate.
    pub async fn client(&self) -> (Client, EventStream) {
        Client::connect(&self.endpoint, "test", Vec::new())
            .await
            .expect("connect and negotiate")
    }

    /// Send one hand-built envelope, bypassing the typed client.
    ///
    /// For the cases a typed client cannot express: a wrong protocol version, a
    /// method the protocol declares and this build has no shape for, or a method
    /// the protocol does not declare at all.
    pub async fn raw_call(&self, method: &str, protocol: u32) -> ResponseEnvelope {
        let (mut reader, mut writer) = connect(&self.endpoint).await.expect("connect");
        // Negotiate first, the way a client does, so what these tests observe
        // is the command's own answer rather than the handshake's.
        writer
            .write(&serde_json::json!({
                "protocol": ProtocolVersion::CURRENT.major,
                "id": "cmd_hello",
                "method": "connection.hello",
                "params": {
                    "protocol": ProtocolVersion::CURRENT,
                    "client_name": "raw",
                    "capabilities": [],
                },
            }))
            .await
            .expect("write the hello");
        let _: serde_json::Value = reader
            .read()
            .await
            .expect("read the hello answer")
            .expect("the server answered the hello");

        writer
            .write(&serde_json::json!({
                "protocol": protocol,
                "id": "cmd_raw",
                "method": method,
                "params": {},
            }))
            .await
            .expect("write the command");
        let deadline = std::time::Duration::from_secs(20);
        tokio::time::timeout(deadline, async move {
            loop {
                let value: serde_json::Value = reader
                    .read()
                    .await
                    .expect("read a frame")
                    .expect("the server answered");
                if value.get("id").and_then(|id| id.as_str()) == Some("cmd_raw") {
                    return serde_json::from_value(value).expect("a response envelope");
                }
            }
        })
        .await
        .expect("the server answered within the deadline")
    }

    /// Send an arbitrary frame and read the answer, if one comes.
    ///
    /// `None` means the server closed without answering, which is itself a
    /// finding for most of these tests.
    pub async fn raw(&self, frame: serde_json::Value) -> Option<ResponseEnvelope> {
        let (mut reader, mut writer) = connect(&self.endpoint).await.expect("connect");
        writer.write(&frame).await.expect("write the frame");
        let deadline = std::time::Duration::from_secs(20);
        tokio::time::timeout(deadline, async move {
            loop {
                let value: serde_json::Value = reader.read().await.ok()??;
                if value.get("id").is_some() {
                    return serde_json::from_value(value).ok();
                }
            }
        })
        .await
        .expect("the server answered or closed within the deadline")
    }

    /// Whether the daemon has ended serving, as one a client's
    /// `daemon.stop` stopped does by itself.
    pub fn server_finished(&self) -> bool {
        self.server.is_finished()
    }

    /// Ask the daemon to stop, and wait for it.
    ///
    /// The wait is asserted rather than swallowed: a daemon that never winds
    /// down should fail the test that asked it to, not pass quietly ten seconds
    /// later.
    pub async fn stop(self) {
        self.shutdown.trigger();
        tokio::time::timeout(std::time::Duration::from_secs(20), self.server)
            .await
            .expect("the daemon wound down when it was asked to")
            .expect("the server task did not panic");
    }
}

/// Build an envelope the way a client would, for raw transport tests.
pub fn envelope(id: &str, method: oath_protocol::Method) -> CommandEnvelope {
    CommandEnvelope {
        protocol: ProtocolVersion::CURRENT.major,
        id: id.to_owned(),
        method,
        params: serde_json::json!({}),
    }
}

/// Read frames until one satisfies `wanted`, or time out.
pub async fn wait_for(
    events: &mut EventStream,
    wanted: impl Fn(&oath_protocol::envelope::EventFrame) -> bool,
) -> oath_protocol::envelope::EventFrame {
    let deadline = std::time::Duration::from_secs(20);
    tokio::time::timeout(deadline, async {
        loop {
            let frame = events.next().await.expect("the stream stayed open");
            if wanted(&frame) {
                return frame;
            }
        }
    })
    .await
    .expect("the awaited frame arrived")
}

/// Drain whatever has already arrived.
pub fn drain(events: &mut EventStream) -> Vec<oath_protocol::envelope::EventFrame> {
    let mut frames = Vec::new();
    while let Some(frame) = events.try_next() {
        frames.push(frame);
    }
    frames
}

/// The typed halves of a raw connection, for tests that never read.
pub type RawHalves = (
    FrameReader<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    FrameWriter<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>,
);

/// The daemon's own store, opened beside it, for what a test seeds or reads
/// that no client method reaches.
pub fn database(harness: &Harness) -> Arc<oath_store::Database> {
    Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&harness.data_dir()),
        ))
        .expect("the daemon's database opens beside it"),
    )
}

/// Put `bytes` into the daemon's own artifact store as `media_type`, named
/// by nothing yet.
pub fn put_artifact(
    harness: &Harness,
    bytes: &[u8],
    media_type: &str,
) -> oath_core::ids::ArtifactId {
    use oath_store::artifact::ArtifactStore as _;
    oath_store::artifact::LocalCasArtifactStore::open(
        oath_store::paths::artifact_root(&harness.data_dir()),
        database(harness),
        Arc::new(oath_core::time::SystemClock),
    )
    .expect("the daemon's artifact store opens beside it")
    .put(
        bytes,
        oath_store::artifact::PutRequest::new(
            oath_core::artifact::ArtifactKind::Display,
            media_type,
        ),
    )
    .expect("stored")
    .id
}

/// Commit `payload` for `session_id`, as its person's, on a stream of its
/// own, beside the running daemon: how a test names an artifact in a
/// session's history without a kernel or a child to make it.
pub fn record_in_session(
    harness: &Harness,
    session_id: oath_core::ids::SessionId,
    payload: oath_core::event::DomainEvent,
) {
    use oath_core::time::Clock as _;
    let db = database(harness);
    let principal = oath_store::repository::session::get(&db.reader().unwrap(), session_id)
        .unwrap()
        .expect("the session is held")
        .principal_id;
    let writer = oath_store::EventWriter::new(db, Arc::new(oath_core::time::SystemClock), 16);
    let operation: oath_core::ids::OperationId = writer.ids().next();
    writer
        .commit(
            oath_core::event::NewEvent::builder(
                oath_core::event::StreamRef::operation(operation),
                oath_core::time::SystemClock.now(),
                payload,
            )
            .principal(principal)
            .session(session_id)
            .build(),
            Vec::new(),
        )
        .expect("recorded");
}

/// Name `artifact_id` in `session_id`'s history as an execution's display
/// of it as `media_type` would.
pub fn display_in_session(
    harness: &Harness,
    session_id: oath_core::ids::SessionId,
    artifact_id: oath_core::ids::ArtifactId,
    media_type: oath_core::kernel::DisplayMediaType,
    size: u64,
) {
    record_in_session(
        harness,
        session_id,
        oath_core::event::DomainEvent::KernelDisplayProduced(
            oath_core::event::KernelDisplayProduced::new(
                oath_core::ids::KernelId::generate(),
                oath_core::ids::OperationId::generate(),
                0,
                vec![oath_core::kernel::DisplayRepresentation {
                    media_type,
                    size,
                    artifact_id,
                }],
                None,
            ),
        ),
    );
}

// A fixture's directory holding a tree made read-only, one directory of it
// unreadable and a link in it to a directory outside, is removed whole by this
// binary's helper, and the directory the link reaches is given nothing.
#[test]
fn a_fixtures_read_only_tree_is_removed_whole_and_nothing_outside_is_changed() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let outside = tempfile::tempdir().unwrap();
    mode(outside.path(), 0o555);
    let dir = tempdir().unwrap();
    let view = dir.path().join("state/workspaces/view");
    std::fs::create_dir_all(view.join("src/inner")).unwrap();
    std::fs::write(view.join("src/inner/lib.rs"), "pub fn f() {}\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), view.join("out")).unwrap();
    mode(&view.join("src/inner"), 0o000);
    mode(&view.join("src"), 0o555);
    mode(&view, 0o555);
    let left = dir.path().to_owned();
    drop(dir);
    assert!(
        std::fs::symlink_metadata(&left).is_err(),
        "nothing of the fixture is left behind"
    );
    let given = std::fs::metadata(outside.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    mode(outside.path(), 0o755);
    assert_eq!(given, 0o555, "the directory outside is given nothing");
}

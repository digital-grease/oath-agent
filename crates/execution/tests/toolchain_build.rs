//! The person's toolchain builds in the sandbox: the usage readiness
//! acceptance.
//!
//! With `~/.rustup` and `~/.cargo` declared, the machine's own, read-only,
//! and the build cache bound, `cargo build` of a crate with a dependency
//! succeeds in a sandbox whose network reaches crates.io through its egress
//! gateway, as a person's answer to the network question would let it; and
//! a second build, its target removed, succeeds in a sandbox with no
//! network at all: the build cache holds what the first fetched, so it asks
//! no question.
//!
//! **Run where the machine has `~/.rustup`**, and the network reaches
//! crates.io: on a machine without `~/.rustup` it says so and passes; the
//! network is not judged, since a machine with a toolchain and none is not one
//! this test is for. The person's home is read, never written: the folders are
//! bound read-only, and the cache and the crate are the test's own, removed
//! with it. The forwarder inside the sandbox is this test binary, re-run as
//! `egress_gateway::forwarder`.

use crate::common;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::sandbox_adversarial::test_landlock_step;
use common::World;
use oath_core::process::{CommandLine, ProcessStatus};
use oath_execution::egress::EgressHost;
use oath_execution::egress::forwarder::Forwarder;
use oath_execution::reserved::ReservedDirectories;
use oath_execution::sandbox::landlock::{Landlock, probe};
use oath_execution::sandbox::toolchain::{
    DEFAULT_CACHE_ENVIRONMENT, Toolchain, ToolchainDeclaration,
};
use oath_execution::supervisor::{Elevated, Launch};
use oath_execution::{
    BubblewrapBackend, CapabilityContext, ProcessSupervisor, ResultPayload, SandboxBackend,
    WorkspaceAccess,
};

/// The forwarder the backend starts inside the first build's sandbox.
fn forwarder() -> Forwarder {
    Forwarder::new(
        std::env::current_exe().unwrap(),
        [
            "--exact",
            "egress_gateway::forwarder",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
            "--",
        ]
        .map(OsString::from)
        .to_vec(),
    )
}

fn text(payload: &ResultPayload) -> String {
    match payload {
        ResultPayload::Inline { text } => text.clone(),
        other => format!("{other:?}"),
    }
}

#[test]
fn a_crate_with_a_dependency_builds_with_the_persons_toolchain_and_again_with_no_network() {
    // Acceptance.
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    if !home.join(".rustup").is_dir() || !home.join(".cargo").is_dir() {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "skipped: this machine has no ~/.rustup and ~/.cargo to declare"
        );
        return;
    }
    let world = World::new();
    let workspace = world.dir.path().join("crate");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname = \"built-in-the-sandbox\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ncfg-if = \"=1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("src/main.rs"),
        "cfg_if::cfg_if! { if #[cfg(unix)] { fn which() -> &'static str { \"unix\" } } \
         else { fn which() -> &'static str { \"other\" } } }\n\
         fn main() { println!(\"built on {}\", which()); }\n",
    )
    .unwrap();
    let reserved = ReservedDirectories::default();
    let declared = ToolchainDeclaration {
        toolchains: vec!["~/.rustup".to_owned(), "~/.cargo".to_owned()],
        path: vec!["~/.cargo/bin".to_owned()],
        cache: true,
        cache_environment: DEFAULT_CACHE_ENVIRONMENT
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
    };
    let toolchain = Arc::new(Toolchain::judge(
        &declared,
        Some(&home),
        &reserved,
        Some(&world.dir.path().join("cache/oath/build-cache")),
    ));
    assert!(toolchain.refused().is_empty(), "{:?}", toolchain.refused());
    let backend = BubblewrapBackend::locate();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(backend.probe())
        .expect("this host builds sandboxes");
    let backend: Arc<dyn SandboxBackend> = Arc::new(backend);
    let hosted = |toolchain: Arc<Toolchain>| {
        ProcessSupervisor::new(
            Arc::clone(&backend),
            world.writer.clone(),
            world.clock.clone(),
            Arc::new(
                oath_store::artifact::LocalCasArtifactStore::open(
                    world.dir.path().join("artifacts"),
                    world.db.clone(),
                    world.clock.clone(),
                )
                .unwrap(),
            ),
        )
        .with_reserved(ReservedDirectories::default())
        .with_toolchain(toolchain)
        // As an installed host has it: what the kernel refuses a sandbox so restricted, a build
        // may need.
        .with_landlock(Landlock::new(probe(), Some(test_landlock_step())))
        .with_egress(Arc::new(EgressHost::new(
            world.dir.path().join("egress"),
            forwarder(),
        )))
    };
    let supervisor = hosted(toolchain);
    let context = CapabilityContext {
        principal_id: world.principal_id,
        agent_id: world.agent_id,
        task_id: world.task_id,
        session_id: world.session_id,
        workspace_id: world.workspace_id,
        operation: None,
    };
    let build_by = |supervisor: &ProcessSupervisor, elevated: Elevated, script: &str| {
        let launch = Launch {
            context: &context,
            access: WorkspaceAccess::ReadWrite,
            workspace_root: &workspace,
            cwd: "/workspace".to_owned(),
            command: CommandLine {
                program: "sh".to_owned(),
                args: vec!["-c".to_owned(), script.to_owned()],
            },
            timeout: Duration::from_secs(600),
            cancel: None,
            python_runtime: None,
            extensions: Vec::new(),
            dispatch: None,
            protection: oath_execution::protected::Protection::fixed(),
            elevated,
        };
        rt.block_on(supervisor.run(launch)).expect("a sandbox ran")
    };
    let build = |elevated: Elevated, script: &str| build_by(&supervisor, elevated, script);
    // The first build fetches its dependency through the gateway, as a
    // person's answer to the network question lets it.
    let destinations = ["index.crates.io:443", "static.crates.io:443"]
        .map(|d| d.parse().unwrap())
        .to_vec();
    let first = build(
        Elevated {
            process_id: Some(supervisor.next_process_id()),
            destinations,
            ..Elevated::none()
        },
        "cargo build --quiet 2>&1 && ./target/debug/built-in-the-sandbox",
    );
    assert_eq!(
        (first.status, first.exit_code),
        (ProcessStatus::Exited, Some(0)),
        "{} {}",
        text(&first.stdout),
        text(&first.stderr)
    );
    assert!(
        text(&first.stdout).contains("built on unix"),
        "{}",
        text(&first.stdout)
    );
    // The second, from nothing built, needs no network: the cache holds
    // what the first fetched.
    let second = build(
        Elevated::none(),
        "rm -rf target && cargo build --quiet 2>&1 && ./target/debug/built-in-the-sandbox",
    );
    assert_eq!(
        (second.status, second.exit_code),
        (ProcessStatus::Exited, Some(0)),
        "{} {}",
        text(&second.stdout),
        text(&second.stderr)
    );
    assert!(text(&second.stdout).contains("built on unix"));
    assert!(
        world
            .dir
            .path()
            .join("cache/oath/build-cache/cargo/registry")
            .is_dir(),
        "the registry is the cache's"
    );
    assert!(Path::new(&home).join(".rustup").is_dir());

    // And the third, from a cache that holds nothing, needs none either where a folder the person
    // shows holds what their own cargo fetched: it is brought over first. Outside `/tmp`, whose
    // place inside is the sandbox's own.
    let target = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target");
    std::fs::create_dir_all(target).unwrap();
    let own = tempfile::tempdir_in(target).unwrap();
    let own = std::fs::canonicalize(own.path()).unwrap().join("cargo");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::rename(
        world
            .dir
            .path()
            .join("cache/oath/build-cache/cargo/registry"),
        own.join("registry"),
    )
    .or_else(|_| {
        // Another disk's.
        let from = world
            .dir
            .path()
            .join("cache/oath/build-cache/cargo/registry");
        let status = std::process::Command::new("cp")
            .arg("-a")
            .args([&from, &own.join("registry")])
            .status()?;
        assert!(status.success());
        Ok::<_, std::io::Error>(())
    })
    .unwrap();
    let declared = ToolchainDeclaration {
        toolchains: vec![
            "~/.rustup".to_owned(),
            "~/.cargo".to_owned(),
            own.display().to_string(),
        ],
        ..declared
    };
    let toolchain = Arc::new(Toolchain::judge(
        &declared,
        Some(&home),
        &ReservedDirectories::default(),
        // On the disk things are built on: `/tmp` may be kept in memory, with too little room for
        // anything to be brought.
        Some(&own.parent().unwrap().join("another/oath/build-cache")),
    ));
    assert!(toolchain.refused().is_empty(), "{:?}", toolchain.refused());
    let afresh = hosted(toolchain);
    let third = build_by(
        &afresh,
        Elevated::none(),
        "rm -rf target && cargo build --quiet 2>&1 && ./target/debug/built-in-the-sandbox",
    );
    assert_eq!(
        (third.status, third.exit_code),
        (ProcessStatus::Exited, Some(0)),
        "{} {}",
        text(&third.stdout),
        text(&third.stderr)
    );
}

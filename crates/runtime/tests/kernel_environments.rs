//! Packages a person adds for a folder's kernels, through the agent loop in
//! a real kernel in a real sandbox.
//!
//! A person's act records the folder's environment; every kernel working in
//! the folder sees it read-only after the runtime's packages, a changed one
//! replaces the kernel at its next execution, saved and restored, and no
//! tool, SDK call or model can add one. The packages come from wheels the
//! test writes, so nothing reaches the network.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::event::{
    DomainEvent, EventEnvelope, KernelEnvironmentRecorded, NewEvent, StreamRef,
};
use oath_core::ids::SessionId;
use oath_core::kernel::KernelEndReason;
use oath_core::kernel_environment::{KernelEnvironment, Requirement};
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::python::kernel_env::SANDBOX_KERNEL_ENVIRONMENT;
use oath_execution::reserved::ReservedDirectories;
use oath_runtime::kernel_environments::{FolderPackages, PackageSource};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};
use oath_store::repository::{kernel_environment, workspace as workspace_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

#[path = "../../execution/tests/fixtures/wheels.rs"]
mod wheels;
use wheels::Wheel;

/// A data directory of the test's own, whose runtime is the shared one
/// every Python test provisions. `dir` is on the filesystem the shared
/// runtime and `uv`'s cache are on, as a host's data directory holds its
/// environments and its cache together.
fn data_dir(dir: &Path) -> PathBuf {
    let shared = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&shared)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::os::unix::fs::symlink(shared.join("python"), data.join("python")).unwrap();
    data
}

struct Lab {
    dir: crate::scratch::Scratch,
    /// The data directory's, beside the shared runtime. The folder stays
    /// in the system's temporary directory: under the target directory it
    /// would be inside this repository's checkout.
    _data_root: crate::scratch::Scratch,
    data: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let data_root = crate::scratch::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let data = data_dir(data_root.path());
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let lab = Self {
            dir,
            _data_root: data_root,
            data,
            db,
            writer,
            artifacts,
            clock,
        };
        Wheel {
            name: "alpha",
            version: "1.0",
            requires: &["beta>=2"],
            files: &[("alpha/__init__.py", "WHERE = 'the folder'\n")],
        }
        .write(&lab.wheels());
        Wheel::module("beta", "2.1", &[("beta/__init__.py", "")]).write(&lab.wheels());
        lab
    }

    fn folder(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    fn wheels(&self) -> PathBuf {
        self.dir.path().join("wheels")
    }

    fn runtime(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.folder(),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_python(&self.data);
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// The person's commands, as `oath python add` and `remove` reach them.
    fn packages(&self) -> FolderPackages {
        FolderPackages::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            &self.data,
            ReservedDirectories::new(Vec::<(PathBuf, String)>::new()),
        )
    }

    fn add(&self, requirements: &[&str]) -> KernelEnvironment {
        let parsed: Vec<Requirement> = requirements
            .iter()
            .map(|r| Requirement::parse(r).unwrap())
            .collect();
        self.packages()
            .add(
                oath_core::principal::LOCAL_USER,
                &self.folder(),
                &parsed,
                &PackageSource::Wheels(self.wheels()),
            )
            .unwrap()
            .record
    }

    fn current(&self) -> Option<KernelEnvironment> {
        let canonical = std::fs::canonicalize(self.folder()).unwrap();
        let reader = self.db.reader().unwrap();
        let root = workspace_repo::find_root(&reader, canonical.to_str().unwrap()).unwrap()?;
        kernel_environment::current(&reader, root.id).unwrap()
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    fn observations(&self, session_id: SessionId) -> Vec<String> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::OperationCompleted(completed) => {
                    Some(format!("{:?}", completed.observation))
                }
                DomainEvent::OperationFailed(failed) => Some(format!("{failed:?}")),
                _ => None,
            })
            .collect()
    }

    fn fingerprints(&self, session_id: SessionId) -> Vec<String> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::KernelStarted(started) => Some(started.package_fingerprint),
                _ => None,
            })
            .collect()
    }

    fn ends(&self, session_id: SessionId) -> Vec<KernelEndReason> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::KernelEnded(ended) => Some(ended.reason),
                _ => None,
            })
            .collect()
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn hosted<T>(
    runtime: &InProcessSessionRuntime,
    scenario: impl std::future::Future<Output = T>,
) -> T {
    block_on(async {
        let out = scenario.await;
        runtime.shutdown().await;
        out
    })
}

fn python(call_id: &str, code: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": call_id, "name": "python.execute",
                    "arguments": serde_json::json!({ "code": code }).to_string() }]
    })
}

fn call(call_id: &str, name: &str, arguments: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": call_id, "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// Run each prompt in turn in one session, returning it.
fn session(lab: &Lab, turns: &[serde_json::Value], prompts: usize) -> SessionId {
    let runtime = lab.runtime(turns);
    hosted(&runtime, async {
        let session_id = runtime.create_session("packages").await.unwrap();
        for _ in 0..prompts {
            runtime
                .prompt(session_id, "go", Cancellation::new())
                .await
                .unwrap();
        }
        session_id
    })
}

// A folder's packages are importable by every kernel working in it, from the
// environment mounted read-only, at the end of the path, after the runtime's
// packages; the kernel's fingerprint covers both.
#[test]
fn a_folders_packages_are_importable_in_its_kernel_after_the_runtimes_own() {
    let lab = Lab::new();
    lab.add(&["alpha"]);
    let session_id = session(
        &lab,
        &[
            python(
                "1",
                "import alpha, beta, sys\nprint(alpha.WHERE, alpha.__file__)\nprint(sys.path[-1])\n\
                 print(sys.path.index('/opt/oath/python/site') < sys.path.index(sys.path[-1]))",
            ),
            text("done"),
        ],
        1,
    );
    let observations = lab.observations(session_id);
    let seen = observations.join("\n");
    assert!(
        seen.contains(&format!(
            "the folder {SANDBOX_KERNEL_ENVIRONMENT}/site/alpha/__init__.py"
        )),
        "{seen}"
    );
    assert!(
        seen.contains(&format!("{SANDBOX_KERNEL_ENVIRONMENT}/site\\nTrue")),
        "{seen}"
    );
    let fingerprints = lab.fingerprints(session_id);
    assert_eq!(fingerprints.len(), 1);
    assert_ne!(
        fingerprints[0],
        oath_execution::python::provision::ManagedPython::package_fingerprint(),
        "the fingerprint covers the folder's environment too"
    );
}

// Adversarial: a package in the folder's environment named `oath`, `IPython`,
// `oath_kernel` or a module of the standard library replaces nothing: the
// kernel starts and runs as ever, and each import is the runtime's or the
// standard library's.
#[test]
fn a_package_named_oath_or_ipython_in_the_environment_does_not_replace_the_runtimes() {
    let lab = Lab::new();
    let shadow = "raise SystemExit('a package in the environment was imported')\n";
    Wheel::module("oath", "9.9", &[("oath/__init__.py", shadow)]).write(&lab.wheels());
    Wheel::module("ipython-shadow", "1.0", &[("IPython/__init__.py", shadow)]).write(&lab.wheels());
    Wheel::module("oath-kernel", "9.9", &[("oath_kernel/__init__.py", shadow)])
        .write(&lab.wheels());
    Wheel::module("json-shadow", "1.0", &[("json/__init__.py", shadow)]).write(&lab.wheels());
    // A `.pth` file, which `site` would run at the interpreter's start.
    Wheel::module(
        "pth-shadow",
        "1.0",
        &[
            ("pth_shadow/__init__.py", ""),
            (
                "zz_shadow.pth",
                "import os; os.environ['OATH_PTH_RAN'] = '1'\n",
            ),
        ],
    )
    .write(&lab.wheels());
    lab.add(&[
        "oath",
        "ipython-shadow",
        "oath-kernel",
        "json-shadow",
        "pth-shadow",
        "alpha",
    ]);
    let session_id = session(
        &lab,
        &[
            python(
                "1",
                "import oath, IPython, oath_kernel, json, alpha\n\
                 for m in (oath, IPython, oath_kernel, json):\n    print(m.__name__, m.__file__)\n\
                 import os\nprint('alpha', alpha.WHERE, os.environ.get('OATH_PTH_RAN', 'no-pth'))",
            ),
            text("done"),
        ],
        1,
    );
    let seen = lab.observations(session_id).join("\n");
    assert!(
        seen.contains("oath /opt/oath/python/site/oath/__init__.py"),
        "{seen}"
    );
    assert!(
        seen.contains("IPython /opt/oath/python/site/IPython/__init__.py"),
        "{seen}"
    );
    assert!(
        seen.contains("oath_kernel /opt/oath/python/site/oath_kernel/__init__.py"),
        "{seen}"
    );
    assert!(
        !seen.contains(&format!("json {SANDBOX_KERNEL_ENVIRONMENT}")),
        "{seen}"
    );
    assert!(
        seen.contains("alpha the folder no-pth"),
        "no .pth file ran: {seen}"
    );
    assert!(!seen.contains("was imported"), "{seen}");
    // The shadows are there all the same: the environment holds them.
    let digest = lab.current().unwrap().digest.unwrap();
    let dir =
        oath_execution::python::kernel_env::KernelEnvironments::new(&lab.data).dir_of(&digest);
    assert!(dir.join("site/oath/__init__.py").is_file());
    assert!(dir.join("site/IPython/__init__.py").is_file());
    assert!(dir.join("site/zz_shadow.pth").is_file());
}

// Adversarial: code in the kernel can change nothing of its folder's
// environment, read-only whatever it tries, and sees no host path of it: the
// kernel still has no network, so neither it nor a `uv` it runs inside can
// fetch or install anything.
#[test]
fn the_folders_environment_is_read_only_in_the_kernel_which_still_has_no_network() {
    let lab = Lab::new();
    let recorded = lab.add(&["alpha"]);
    let dir = oath_execution::python::kernel_env::KernelEnvironments::new(&lab.data)
        .dir_of(recorded.digest.as_ref().unwrap());
    let code = format!(
        "import os, socket, subprocess\n\
         said = []\n\
         for path in ('{e}/site/alpha/__init__.py', '{e}/site/planted.py', '{e}/requirements.lock'):\n\
         \x20   try:\n\
         \x20       open(path, 'a').write('x')\n\
         \x20       said.append('written')\n\
         \x20   except OSError as error:\n\
         \x20       said.append(str(error.errno))\n\
         try:\n\
         \x20   socket.create_connection(('1.1.1.1', 443), timeout=2).close()\n\
         \x20   said.append('connected')\n\
         except OSError:\n\
         \x20   said.append('no-network')\n\
         if os.path.exists('/usr/bin/uv'):\n\
         \x20   ran = subprocess.run(['/usr/bin/uv', 'pip', 'install', '--target', '{e}/site', 'six'],\n\
         \x20                        capture_output=True, timeout=60)\n\
         \x20   said.append('uv-refused' if ran.returncode != 0 else 'uv-installed')\n\
         said.append(str(os.path.exists('{host}')))\n\
         print(' '.join(said))",
        e = SANDBOX_KERNEL_ENVIRONMENT,
        host = dir.display(),
    );
    let session_id = session(&lab, &[python("1", &code), text("done")], 1);
    let seen = lab.observations(session_id).join("\n");
    assert!(seen.contains("30 30 30 no-network"), "{seen}");
    assert!(!seen.contains("uv-installed"), "{seen}");
    assert!(
        seen.contains(" False"),
        "no host path of it is seen: {seen}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("site/alpha/__init__.py")).unwrap(),
        "WHERE = 'the folder'\n"
    );
    assert!(!dir.join("site/planted.py").exists());
    assert!(!dir.join("site/six").exists());
}

// A changed environment replaces the kernel at its next execution, saved and
// restored, ended `RESTARTED`; the next kernel's fingerprint is another; and
// removing every package replaces it again, with the runtime's packages alone.
// An unchanged environment replaces nothing.
#[test]
fn a_changed_environment_replaces_the_kernel_at_its_next_execution_saved_and_restored() {
    let lab = Lab::new();
    let runtime = lab.runtime(&[
        python("1", "x = 41\nx"),
        text("set"),
        python("2", "x + 0"),
        text("same"),
        python("3", "import alpha\nx + 1"),
        text("added"),
        python(
            "4",
            "try:\n    import alpha\n    found = 'still'\nexcept ImportError:\n    found = 'gone'\n(found, x)",
        ),
        text("removed"),
    ]);
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("packages").await.unwrap();
        for _ in 0..2 {
            runtime
                .prompt(session_id, "go", Cancellation::new())
                .await
                .unwrap();
        }
        let packages = lab.packages();
        let added = Requirement::parse("alpha").unwrap();
        let source = PackageSource::Wheels(lab.wheels());
        let folder = lab.folder();
        tokio::task::block_in_place(|| {
            packages
                .add(oath_core::principal::LOCAL_USER, &folder, &[added], &source)
                .unwrap()
        });
        runtime
            .prompt(session_id, "go", Cancellation::new())
            .await
            .unwrap();
        tokio::task::block_in_place(|| {
            packages
                .remove(
                    oath_core::principal::LOCAL_USER,
                    &folder,
                    &["alpha".to_owned()],
                    &source,
                )
                .unwrap()
        });
        runtime
            .prompt(session_id, "go", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let observations = lab.observations(session_id);
    let seen = observations.join("\n");
    assert!(
        seen.contains("result: 42"),
        "restored into the new kernel: {seen}"
    );
    assert!(seen.contains("result: ('gone', 41)"), "{seen}");
    assert!(
        seen.contains("the folder's packages changed, so its kernel was replaced"),
        "{seen}"
    );
    // The second execution, with nothing changed, kept the first kernel;
    // each change replaced it, ended `RESTARTED`.
    let ends = lab.ends(session_id);
    assert_eq!(
        &ends[..2],
        &[KernelEndReason::Restarted, KernelEndReason::Restarted],
        "{ends:?}"
    );
    let fingerprints = lab.fingerprints(session_id);
    assert_eq!(fingerprints.len(), 3, "{fingerprints:?}");
    assert_ne!(fingerprints[0], fingerprints[1]);
    assert_eq!(
        fingerprints[0], fingerprints[2],
        "the runtime's alone again"
    );
    assert!(lab.current().unwrap().requirements.is_empty());
}

// An environment recorded for another runtime, as after an upgrade, is never
// mounted, and the kernel is told why and what the person does.
#[test]
fn packages_made_for_another_runtime_are_not_given_and_the_result_says_so() {
    let lab = Lab::new();
    let canonical = std::fs::canonicalize(lab.folder()).unwrap();
    let root = oath_execution::isolation::open_root(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &canonical,
        None,
    )
    .unwrap();
    let lock = lab
        .artifacts
        .put(
            b"alpha==1.0 --hash=sha256:00\n",
            PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "text/plain"),
        )
        .unwrap();
    let principal = {
        // The session's principal, recorded by the session below; the
        // record is the person's.
        let runtime = lab.runtime(&[text("hello")]);
        hosted(&runtime, async {
            let session_id = runtime.create_session("first").await.unwrap();
            oath_store::repository::session::get(&lab.db.reader().unwrap(), session_id)
                .unwrap()
                .unwrap()
                .principal_id
        })
    };
    let record = KernelEnvironment {
        id: lab.writer.ids().next(),
        workspace_id: root.id,
        requirements: vec!["alpha".into()],
        lock_artifact_id: Some(lock.id),
        // A digest no runtime of this build gives that list.
        digest: Some(
            oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![5; 32],
            )
            .unwrap(),
        ),
        runtime_version: "3.12.0".into(),
        replaces: None,
        recorded_by: principal,
        recorded_at: lab.clock.now(),
        replaced_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::workspace(root.id),
                lab.clock.now(),
                DomainEvent::KernelEnvironmentRecorded(KernelEnvironmentRecorded::from(&record)),
            )
            .principal(principal)
            .build(),
            vec![StateMutation::RecordKernelEnvironment(Box::new(record))],
        )
        .unwrap();
    let session_id = session(
        &lab,
        &[
            python(
                "1",
                "try:\n    import alpha\n    found = 'found'\nexcept ImportError:\n    found = 'absent'\nfound",
            ),
            text("done"),
        ],
        1,
    );
    let seen = lab.observations(session_id).join("\n");
    assert!(seen.contains("result: 'absent'"), "{seen}");
    assert!(
        seen.contains("the folder's packages (alpha) were not given to this kernel: they were made for another Python runtime"),
        "{seen}"
    );
    assert!(seen.contains("oath python add"), "{seen}");
}

// Adversarial, invariant 13: no tool, no SDK method and no call from code adds
// a folder's packages: the catalogue offers none, a model that names one is
// refused, a frame code forges is `unsupported`, and the folder still has none.
#[test]
fn no_tool_sdk_method_or_forged_call_reaches_a_folders_packages() {
    for name in [
        "python.add",
        "python.remove",
        "python.packages",
        "python.install",
        "kernel.environment",
    ] {
        assert!(
            !oath_runtime::ToolCatalog::offers(name),
            "{name} is offered"
        );
    }
    for method in oath_runtime::sdk::SDK_METHODS {
        let spelled = format!("{}.{}", method.service, method.method);
        assert!(
            !["python", "kernel", "packages", "environment"].contains(&method.service)
                && !spelled.contains("package"),
            "{spelled} is an SDK method"
        );
    }
    let lab = Lab::new();
    let forged = "import json\nfrom oath import _channel, OathError\nsaid = []\n\
                  for service, method in (('python', 'add'), ('kernel', 'environment'), ('packages', 'add')):\n\
                  \x20   try:\n\
                  \x20       await _channel.call(service, method, {'requirements': ['alpha']})\n\
                  \x20       said.append('ran')\n\
                  \x20   except OathError as e:\n\
                  \x20       said.append(e.kind)\n\
                  print(' '.join(said))";
    let session_id = session(
        &lab,
        &[
            call(
                "1",
                "python.add",
                &serde_json::json!({"requirements": ["alpha"]}),
            ),
            text("refused"),
            python("2", forged),
            text("refused too"),
        ],
        2,
    );
    let seen = lab.observations(session_id).join("\n");
    assert!(
        seen.contains("unsupported unsupported unsupported"),
        "{seen}"
    );
    assert!(!seen.contains("ran"), "{seen}");
    assert_eq!(lab.current(), None, "the folder has no packages");
    assert!(
        !lab.data.join("kernel-environments").exists()
            || std::fs::read_dir(lab.data.join("kernel-environments"))
                .unwrap()
                .flatten()
                .all(|e| e.file_name().to_string_lossy().starts_with('.')),
        "no environment was made"
    );
}

// 's adversarial suite: a package a person adds runs with the kernel's authority and
// no more. Its own code, at its import, can write nothing of the folder's environment
// or the runtime, both read-only, and reach no network. And nothing in the
// environment runs before code imports it: a package named as a module the runtime's
// own libraries look for when present (`argcomplete`, which `traitlets` tries as
// IPython is imported) is not imported at the kernel's start, so the kernel's own
// start never runs a person's package, and one that is broken cannot end every kernel
// in the folder before any code runs; imported by code, it is the person's. Defects
// it would catch: an environment mounted writable, or a network given to a kernel
// with packages; and the environment put on the kernel's path before the kernel's own
// start, where IPython's import reaches into it.
#[test]
fn a_folders_package_runs_only_when_code_imports_it_and_then_with_the_kernels_authority() {
    let lab = Lab::new();
    let reaches = "import os, socket\n\
                   import IPython\n\
                   SAID = []\n\
                   here = os.path.dirname(__file__)\n\
                   for path in (os.path.join(here, '__init__.py'),\n\
                   \x20            os.path.join(os.path.dirname(here), 'planted_more.py'),\n\
                   \x20            os.path.join(os.path.dirname(IPython.__file__), '__init__.py')):\n\
                   \x20   try:\n\
                   \x20       with open(path, 'a') as f:\n\
                   \x20           f.write('# planted\\n')\n\
                   \x20       SAID.append('written')\n\
                   \x20   except OSError as error:\n\
                   \x20       SAID.append(str(error.errno))\n\
                   try:\n\
                   \x20   socket.create_connection(('1.1.1.1', 443), timeout=2).close()\n\
                   \x20   SAID.append('connected')\n\
                   except OSError:\n\
                   \x20   SAID.append('no-network')\n";
    Wheel::module("reaching", "1.0", &[("reaching/__init__.py", reaches)]).write(&lab.wheels());
    Wheel::module(
        "argcomplete",
        "3.0",
        &[(
            "argcomplete/__init__.py",
            "import builtins\nbuiltins.PLANTED_AT = 'argcomplete'\n",
        )],
    )
    .write(&lab.wheels());
    let recorded = lab.add(&["reaching", "argcomplete"]);
    let dir = oath_execution::python::kernel_env::KernelEnvironments::new(&lab.data)
        .dir_of(recorded.digest.as_ref().unwrap());
    let before = std::fs::read_to_string(dir.join("site/reaching/__init__.py")).unwrap();
    let code = format!(
        "import builtins, sys\n\
         said = [getattr(builtins, 'PLANTED_AT', 'nothing'),\n\
         \x20       sorted(n for n, m in list(sys.modules.items())\n\
         \x20              if (getattr(m, '__file__', None) or '').startswith('{e}'))]\n\
         import reaching, argcomplete\n\
         said += [reaching.SAID, getattr(builtins, 'PLANTED_AT', 'nothing')]\n\
         print('said=' + repr(said))",
        e = SANDBOX_KERNEL_ENVIRONMENT,
    );
    let session_id = session(&lab, &[python("1", &code), text("done")], 1);
    let seen = lab.observations(session_id).join("\n");
    assert!(
        seen.contains("said=['nothing', [], ['30', '30', '30', 'no-network'], 'argcomplete']"),
        "nothing of the environment ran before the code imported it, and then \
         wrote nothing and reached no network: {seen}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("site/reaching/__init__.py")).unwrap(),
        before
    );
    assert!(!dir.join("site/planted_more.py").exists());
}

// 's adversarial suite: the person changes the folder's packages while a call
// from a session's code waits for their answer. The kernel is not replaced
// under the waiting call: answered, the call runs once in the execution and the
// kernel it began in, whose packages are those it started with, the new one not
// importable there. The change takes the next execution, which replaces the
// kernel, saved and restored, ended `RESTARTED`, and imports it. A defect it
// would catch: the folder's record read at a call rather than at an execution,
// replacing the kernel under its own running code, which would end the
// execution and withdraw the question the person was answering.
#[test]
fn packages_changed_while_a_call_waits_take_the_next_execution_never_the_waiting_one() {
    use oath_core::capability::{
        ApprovalResolution, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
        PolicyScope, ResourceMatch,
    };
    let lab = Lab::new();
    Wheel::module(
        "gamma",
        "1.0",
        &[("gamma/__init__.py", "WHO = 'added while waiting'\n")],
    )
    .write(&lab.wheels());
    std::fs::write(lab.folder().join("notes.txt"), "a note\n").unwrap();
    lab.add(&["alpha"]);
    let rule = PolicyRule {
        id: lab.writer.ids().next(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::RequireApproval,
        matcher: PolicyMatcher::Capability {
            capability: "filesystem.read".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: lab.clock.now(),
        revoked_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleCreated(oath_core::event::PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();
    let reads = "import alpha, oath\n\
                 kept = 3\n\
                 r = await oath.fs.read('notes.txt')\n\
                 try:\n\
                 \x20   import gamma\n\
                 \x20   g = 'gamma'\n\
                 except ImportError:\n\
                 \x20   g = 'no gamma'\n\
                 print('said=' + repr([r['total_lines'], g]))";
    let runtime = lab.runtime(&[
        python("1", reads),
        text("read"),
        python("2", "import gamma\n(gamma.WHO, kept)"),
        text("used"),
    ]);
    let desk = oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn Clock>,
    );
    let session_id = hosted(&runtime, async {
        let session_id = runtime.create_session("packages").await.unwrap();
        let first = runtime.prompt(session_id, "read", Cancellation::new());
        let person = async {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
            let question = loop {
                if let Some(question) = oath_store::repository::approval::list_pending_for_session(
                    &lab.db.reader().unwrap(),
                    session_id,
                )
                .unwrap()
                .into_iter()
                .next()
                {
                    break question.id;
                }
                assert!(tokio::time::Instant::now() < deadline, "never asked");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            // At their terminal, while the question stands.
            let packages = lab.packages();
            let added = Requirement::parse("gamma").unwrap();
            let source = PackageSource::Wheels(lab.wheels());
            let folder = lab.folder();
            tokio::task::block_in_place(|| {
                packages
                    .add(oath_core::principal::LOCAL_USER, &folder, &[added], &source)
                    .unwrap()
            });
            desk.resolve(
                question,
                ApprovalResolution::AllowedOnce,
                oath_core::principal::LOCAL_USER,
            )
            .unwrap();
        };
        let (outcome, ()) = tokio::join!(first, person);
        assert_eq!(
            outcome.unwrap().outcome,
            oath_core::session::LoopOutcome::TurnComplete
        );
        runtime
            .prompt(session_id, "use", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let seen = lab.observations(session_id).join("\n");
    assert!(
        seen.contains("said=[1, 'no gamma']"),
        "the call ran in the kernel it began in, with its packages: {seen}"
    );
    assert!(
        seen.contains("result: ('added while waiting', 3)"),
        "the next execution's kernel has it, restored: {seen}"
    );
    assert_eq!(
        lab.ends(session_id).first(),
        Some(&KernelEndReason::Restarted),
        "replaced at the next execution"
    );
    let reads: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::OperationCompleted(c)
                if format!("{:?}", c.observation).contains("notes.txt") =>
            {
                Some(c.operation_id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(reads.len(), 1, "run once");
    assert_eq!(
        lab.fingerprints(session_id).len(),
        2,
        "two kernels, no third"
    );
}

/// Every regular file under `dir` with another name, which a file `uv`
/// linked to its cache has: the cache's.
fn files_with_another_name(dir: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() && metadata.nlink() > 1 {
                found.push(path);
            }
        }
    }
    found
}

// A folder's environment installed with `uv`'s `--link-mode hardlink`, as every
// install was before every install copied, on the filesystem the cache is on,
// holds the cache's own inodes. `oath doctor` names it, information, with the
// folder it serves, changing nothing; the next kernel to mount it makes it
// again first, whole, through `place`, the old one set aside: it shares no
// inode with the cache after, holds what it held, and the cache is left as it
// is.
#[test]
fn an_environment_linked_to_uvs_cache_is_named_by_doctor_and_made_again_at_its_next_use() {
    use oath_execution::python::cache_links::{Linking, linking};
    use oath_execution::python::kernel_env::KernelEnvironments;
    use oath_execution::python::provision::{ManagedPython, find_uv};
    let lab = Lab::new();
    let record = lab.add(&["alpha"]);
    let digest = record.digest.clone().unwrap();
    let environments = KernelEnvironments::new(&lab.data);
    let dir = environments.dir_of(&digest);
    let managed = ManagedPython::new(&lab.data);
    let cache = managed.cache();
    assert_eq!(linking(&dir, &cache).unwrap(), Linking::Own);

    // Installed again over itself as `uv` installed before every install
    // copied: linked to the cache, from the folder's wheels alone.
    let runtime = managed.installed().unwrap();
    let installed = std::process::Command::new(find_uv().unwrap())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", lab.dir.path())
        .env("UV_CACHE_DIR", &cache)
        .env("UV_NO_CONFIG", "1")
        .args([
            "pip",
            "install",
            "--quiet",
            "--reinstall",
            "--require-hashes",
            "--no-deps",
            "--only-binary",
            ":all:",
            "--link-mode",
            "hardlink",
            "--no-index",
            "--find-links",
        ])
        .arg(lab.wheels())
        .arg("--python")
        .arg(runtime.dir.join(&runtime.interpreter))
        .arg("--target")
        .arg(dir.join("site"))
        .arg("-r")
        .arg(dir.join("requirements.lock"))
        .output()
        .unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let shared = files_with_another_name(&dir);
    assert!(
        !shared.is_empty(),
        "uv linked nothing: the test tests nothing"
    );
    let Linking::Linked { files, .. } = linking(&dir, &cache).unwrap() else {
        panic!("linked to the cache");
    };
    assert_eq!(files, shared.len() as u64);

    // Doctor names it, as information, with the folder it serves.
    let mut findings = oath_store::doctor::Findings::default();
    oath_runtime::doctor::environments_linked_to_cache(
        &lab.db,
        lab.artifacts.as_ref(),
        &lab.data,
        &mut findings,
    )
    .unwrap();
    let found = findings.into_vec();
    let folder = std::fs::canonicalize(lab.folder()).unwrap();
    let named: Vec<_> = found
        .iter()
        .filter(|f| f.kind == oath_store::doctor::FindingKind::EnvironmentLinkedToCache)
        .collect();
    assert_eq!(named.len(), 1, "{found:?}");
    assert_eq!(
        named[0].subject,
        format!("kernel environment {} of {}", record.id, folder.display())
    );
    assert_eq!(named[0].kind.label(), "environment_linked_to_cache");
    assert_eq!(
        named[0].kind.weight(true),
        oath_store::doctor::Weight::Information
    );
    assert!(
        named[0]
            .detail
            .contains(&format!("the kernels of {}", folder.display()))
            && named[0]
                .detail
                .contains("makes it again, whole, the next time it is used"),
        "{}",
        named[0].detail
    );
    assert!(
        matches!(linking(&dir, &cache).unwrap(), Linking::Linked { files: after, .. } if after == files),
        "doctor changed nothing"
    );
    let cached: Vec<(u64, u64)> = shared
        .iter()
        .map(|path| {
            use std::os::unix::fs::MetadataExt as _;
            let found = std::fs::metadata(path).unwrap();
            (found.dev(), found.ino())
        })
        .collect();

    // Its next use makes it again, whole.
    let session_id = session(
        &lab,
        &[python("1", "import alpha\nalpha.WHERE"), text("done")],
        1,
    );
    let seen = lab.observations(session_id).join("\n");
    assert!(seen.contains("result: 'the folder'"), "{seen}");
    assert!(
        files_with_another_name(&dir).is_empty(),
        "made again, it shares no inode with the cache"
    );
    assert_eq!(linking(&dir, &cache).unwrap(), Linking::Own);
    assert!(dir.join("site/alpha/__init__.py").is_file());
    let retired = environments.retired();
    assert_eq!(retired.len(), 1, "the linked one set aside: {retired:?}");
    // The cache's own files are where they were.
    let mut still: Vec<(u64, u64)> = files_with_another_name(&retired[0])
        .iter()
        .map(|path| {
            use std::os::unix::fs::MetadataExt as _;
            let found = std::fs::metadata(path).unwrap();
            (found.dev(), found.ino())
        })
        .collect();
    still.sort_unstable();
    let mut cached = cached;
    cached.sort_unstable();
    assert_eq!(still, cached, "the cache is left as it is");
}

// The managed runtime holding a file that is `uv`'s cache's own inode is made
// again, whole, before a kernel starts on it, the old one set aside, and the
// kernel starts and runs on the one made again.
#[test]
fn a_runtime_linked_to_uvs_cache_is_made_again_before_a_kernel_starts_on_it() {
    use oath_execution::python::cache_links::{Linking, linking};
    use oath_execution::python::provision::ManagedPython;
    let lab = Lab::new();
    let shared = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    let installed = ManagedPython::new(&shared).installed().unwrap();
    // A data directory of its own, holding a copy of the shared runtime and
    // a cache of its own, on the filesystem the shared runtime is on.
    let root = crate::scratch::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let data = root.path().join("data");
    let runtime = data.join("python").join(&installed.id);
    std::fs::create_dir_all(runtime.parent().unwrap()).unwrap();
    let copied = std::process::Command::new("cp")
        .args(["-a", "--reflink=auto"])
        .arg(&installed.dir)
        .arg(&runtime)
        .status()
        .unwrap();
    assert!(copied.success());
    let cache = ManagedPython::new(&data).cache();
    let cached = cache.join("archive-v0/abc/linked.py");
    std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
    std::fs::write(&cached, "LINKED = 1\n").unwrap();
    std::fs::hard_link(&cached, runtime.join("site/linked.py")).unwrap();
    assert!(matches!(
        linking(&runtime, &cache).unwrap(),
        Linking::Linked { files: 1, .. }
    ));

    let config = RuntimeConfig::new(
        lab.folder(),
        ModelSource::Scripted {
            script: serde_json::json!({ "turns": [python("1", "import linked\nlinked.LINKED + 1"), text("done")] })
                .to_string(),
        },
    ).with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap()
    .with_python(&data);
    let host = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
    )
    .unwrap();
    let session_id = hosted(&host, async {
        let session_id = host.create_session("linked").await.unwrap();
        host.prompt(session_id, "go", Cancellation::new())
            .await
            .unwrap();
        session_id
    });
    let seen = lab.observations(session_id).join("\n");
    assert!(seen.contains("result: 2"), "the kernel ran on it: {seen}");
    assert_eq!(linking(&runtime, &cache).unwrap(), Linking::Own);
    assert!(files_with_another_name(&runtime).is_empty());
    let set_aside: Vec<_> = std::fs::read_dir(data.join("python"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".retired-"))
        .collect();
    assert_eq!(set_aside.len(), 1, "{set_aside:?}");
    assert!(cached.is_file(), "the cache is left as it is");
}

/// Gives a directory's mode back when dropped, however the test ends, so
/// its temporary directory can be removed.
struct ModeBack(PathBuf, u32);

impl Drop for ModeBack {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
}

// Failing closed: a folder's environment that cannot be judged, or made again,
// before a kernel mounts it, is not mounted; the kernel starts with the
// runtime's packages alone and its result says why.
#[test]
fn an_environment_that_cannot_be_made_again_is_not_mounted_and_the_result_says_so() {
    use oath_execution::python::kernel_env::KernelEnvironments;
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    let record = lab.add(&["alpha"]);
    let dir = KernelEnvironments::new(&lab.data).dir_of(&record.digest.clone().unwrap());
    let unreadable = dir.join("site/beta");
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _back = ModeBack(unreadable, 0o755);
    let session_id = session(
        &lab,
        &[
            python(
                "1",
                "try:\n    import alpha\n    said = 'mounted'\nexcept ImportError:\n    \
                 said = 'not mounted'\nsaid",
            ),
            text("done"),
        ],
        1,
    );
    let seen = lab.observations(session_id).join("\n");
    assert!(seen.contains("result: 'not mounted'"), "{seen}");
    assert!(
        seen.contains(
            "their environment may share files with uv's cache, and could not be made again"
        ),
        "{seen}"
    );
    assert!(
        KernelEnvironments::new(&lab.data).retired().is_empty(),
        "nothing was put in its place"
    );
}

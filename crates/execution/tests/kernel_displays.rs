//! What an execution displays, from a real kernel in a real sandbox and from
//! a hostile one speaking the protocol.
//!
//! The kernel's publisher turns `display()`, an object's rich
//! representations and a final expression's other forms into display
//! frames, within its bounds; the host puts them together and bounds them
//! again, handing a display on only once it is whole. A kernel that breaks
//! the protocol has nothing of the broken display kept: the handler that
//! would store it is never called.
//!
//! Like `python_runtime`'s, these tests fail rather than skip when the
//! runtime cannot be provisioned.

use crate::common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::ids::ArtifactId;
use oath_core::kernel::{DisplayMediaType, DisplayRepresentation};
use oath_core::process::CommandLine;
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::python::display::{Display, Displays, MAX_DISPLAYS};
use oath_execution::python::kernel::{Execution, HostCallHandler, Kernel, KernelError};
use oath_execution::python::protocol::{DropReason, HostCallError};
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::supervisor::Launch;
use oath_execution::{BubblewrapBackend, CapabilityContext, ProcessSupervisor, WorkspaceAccess};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

/// The runtime every test in the workspace shares.
fn runtime() -> Runtime {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    ManagedPython::new(&data)
        .install()
        .expect("the managed Python runtime provisions (needs uv, and the network once)")
}

/// A one-pixel PNG.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

struct Lab {
    _world: World,
    supervisor: ProcessSupervisor,
    context: CapabilityContext,
    workspace: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        let supervisor = ProcessSupervisor::new(
            Arc::new(BubblewrapBackend::locate()),
            world.writer.clone(),
            Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
            artifacts,
        );
        let context = CapabilityContext {
            principal_id: world.principal_id,
            agent_id: world.agent_id,
            task_id: world.task_id,
            session_id: world.session_id,
            workspace_id: world.workspace_id,
            operation: None,
        };
        Self {
            _world: world,
            supervisor,
            context,
            workspace,
        }
    }

    /// `arguments` run by the runtime's interpreter in a sandbox, as a
    /// kernel is.
    async fn launch(&self, runtime: &Runtime, arguments: Vec<String>) -> Kernel {
        let channelled = self
            .supervisor
            .start_channelled(Launch {
                elevated: oath_execution::supervisor::Elevated::none(),
                context: &self.context,
                access: WorkspaceAccess::ReadOnly,
                workspace_root: &self.workspace,
                cwd: "/workspace".into(),
                command: CommandLine {
                    program: runtime.sandbox_interpreter(),
                    args: arguments,
                },
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: Some(runtime.dir.clone()),
                extensions: Vec::new(),
                dispatch: None,
                protection: Default::default(),
            })
            .await
            .unwrap();
        Kernel::connect(channelled).await.unwrap()
    }

    /// The real kernel.
    async fn kernel(&self, runtime: &Runtime) -> Kernel {
        self.launch(runtime, Runtime::kernel_arguments()).await
    }

    /// A kernel that announces itself and answers every execution with the
    /// frames `script`, Python, writes with `send`, `e` naming the
    /// execution: a hostile one, speaking the protocol as it likes.
    async fn scripted(&self, runtime: &Runtime, script: &str) -> Kernel {
        let program = format!(
            "import json, sys\n\
             def send(frame):\n\
             \x20   sys.stdout.write(json.dumps(frame) + '\\n')\n\
             \x20   sys.stdout.flush()\n\
             send({{'type': 'hello', 'protocol': '1.1', 'runtime_version': '3', 'package_fingerprint': 'x'}})\n\
             for line in sys.stdin:\n\
             \x20   message = json.loads(line)\n\
             \x20   if message.get('type') == 'shutdown':\n\
             \x20       break\n\
             \x20   if message.get('type') != 'execute':\n\
             \x20       continue\n\
             \x20   e = message['execution_id']\n\
             \x20   send({{'type': 'execution_started', 'execution_id': e}})\n\
             {}\n\
             \x20   send({{'type': 'execution_completed', 'execution_id': e, 'status': 'ok', \
             'catalog': {{'entries': [], 'total': 0}}}})\n",
            script
                .lines()
                .map(|line| format!("    {line}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        self.launch(
            runtime,
            vec!["-I".into(), "-B".into(), "-c".into(), program],
        )
        .await
    }
}

/// Keeps every display it is handed, as the runtime's handler stores one,
/// and answers no host call.
#[derive(Default)]
struct Keeper {
    displays: Vec<Display>,
}

#[async_trait::async_trait]
impl HostCallHandler for Keeper {
    async fn call(
        &mut self,
        _service: &str,
        _method: &str,
        _arguments: serde_json::Value,
        _stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<serde_json::Value, HostCallError> {
        Err(HostCallError {
            kind: "unsupported".into(),
            message: "no host calls here".into(),
        })
    }

    async fn display(&mut self, display: Display) -> Result<Vec<DisplayRepresentation>, String> {
        let stored = display
            .representations
            .iter()
            .map(|r| DisplayRepresentation {
                media_type: r.media_type,
                size: r.bytes.len() as u64,
                artifact_id: ArtifactId::generate(),
            })
            .collect();
        self.displays.push(display);
        Ok(stored)
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

async fn run(kernel: &Kernel, id: &str, code: &str, keeper: &mut Keeper) -> Execution {
    let ran = kernel
        .execute(id, code, Duration::from_secs(60), None, keeper)
        .await
        .unwrap();
    assert_eq!(ran.status, "ok", "{ran:?}");
    ran
}

/// A display's media types, in the order `DisplayMediaType` declares them.
fn types(display: &Display) -> Vec<DisplayMediaType> {
    let mut types: Vec<DisplayMediaType> = display
        .representations
        .iter()
        .map(|r| r.media_type)
        .collect();
    types.sort();
    types
}

fn bytes_of(display: &Display, media_type: DisplayMediaType) -> &[u8] {
    &display
        .representations
        .iter()
        .find(|r| r.media_type == media_type)
        .expect("the representation")
        .bytes
}

fn png() -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(PNG)
        .unwrap()
}

// `display(Image(...))` and an object's `_repr_png_`, with no plotting library
// in the runtime, reach the host as a PNG display with its text form, the bytes
// exactly as made.
#[test]
fn an_image_displayed_reaches_the_host_as_its_png_and_its_text_form() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let ran = run(
            &kernel,
            "e1",
            &format!(
                "import base64\n\
                 from IPython.display import Image, display\n\
                 png = base64.b64decode('{PNG}')\n\
                 display(Image(data=png))\n\
                 class Raw:\n\
                 \x20   def _repr_png_(self):\n\
                 \x20       return png\n\
                 \x20   def __repr__(self):\n\
                 \x20       return 'Raw()'\n\
                 display(Raw())\n\
                 print('after')"
            ),
            &mut keeper,
        )
        .await;
        assert_eq!(ran.stdout, "after\n", "a display is not printed");
        assert_eq!(keeper.displays.len(), 2, "{:?}", ran.displays);
        for (index, display) in keeper.displays.iter().enumerate() {
            assert_eq!(display.index, index as u32);
            assert_eq!(
                types(display),
                [DisplayMediaType::ImagePng, DisplayMediaType::TextPlain]
            );
            assert_eq!(bytes_of(display, DisplayMediaType::ImagePng), png());
        }
        assert_eq!(keeper.displays[1].text().as_deref(), Some("Raw()"));
        assert_eq!(ran.displays.kept.len(), 2);
        assert_eq!(ran.displays.kept[1].text.as_deref(), Some("Raw()"));
        assert!(ran.displays.dropped.is_empty() && ran.displays.refused.is_empty());

        // A second execution numbers its displays from zero again.
        run(&kernel, "e2", "display(Raw())", &mut keeper).await;
        assert_eq!(keeper.displays[2].index, 0);
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

// An object's `_repr_html_` is a display of its HTML and its text form; and a
// final expression's value keeps its text form as the result while its other
// representations become a display.
#[test]
fn html_and_a_final_value_s_rich_forms_are_displays_and_its_text_the_result() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let ran = run(
            &kernel,
            "e1",
            "class Table:\n\
             \x20   def _repr_html_(self):\n\
             \x20       return '<table><tr><td>1</td></tr></table>'\n\
             \x20   def __repr__(self):\n\
             \x20       return 'Table(1)'\n\
             display(Table())\n\
             Table()",
            &mut keeper,
        )
        .await;
        assert_eq!(ran.result.as_deref(), Some("Table(1)"));
        assert_eq!(keeper.displays.len(), 2, "{:?}", ran.displays);
        for display in &keeper.displays {
            assert_eq!(
                types(display),
                [DisplayMediaType::TextHtml, DisplayMediaType::TextPlain]
            );
            assert_eq!(
                bytes_of(display, DisplayMediaType::TextHtml),
                b"<table><tr><td>1</td></tr></table>"
            );
        }
        // A value with only a text form is a result and no display.
        let plain = run(&kernel, "e2", "41 + 1", &mut keeper).await;
        assert_eq!(plain.result.as_deref(), Some("42"));
        assert!(plain.displays.is_empty(), "{:?}", plain.displays);
        assert_eq!(keeper.displays.len(), 2);
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

// A media type a display does not keep, a script's or a widget's, is dropped
// and named, and the rest of the display kept.
#[test]
fn a_script_or_widget_representation_is_dropped_and_named() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let ran = run(
            &kernel,
            "e1",
            "display({'application/javascript': 'alert(1)', \
             'application/vnd.jupyter.widget-view+json': {'model_id': 'x'}, \
             'text/plain': 'a widget'}, raw=True)",
            &mut keeper,
        )
        .await;
        assert_eq!(types(&keeper.displays[0]), [DisplayMediaType::TextPlain]);
        let dropped: Vec<(&str, DropReason)> = ran
            .displays
            .dropped
            .iter()
            .map(|d| (d.media_type.as_str(), d.reason))
            .collect();
        assert_eq!(
            dropped,
            [
                ("application/javascript", DropReason::MediaType),
                (
                    "application/vnd.jupyter.widget-view+json",
                    DropReason::MediaType
                )
            ]
        );
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

// Each bound in the kernel: past sixteen displays the rest are counted, a
// representation past 4 MiB is dropped, and past 16 MiB in all what does not
// fit is dropped; each is named in the result.
#[test]
fn each_bound_drops_what_does_not_fit_and_names_it() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let counted = run(&kernel, "e1", "for i in range(20):\n    display(i)", &mut keeper).await;
        assert_eq!(counted.displays.kept.len(), MAX_DISPLAYS as usize);
        assert_eq!(counted.displays.past_count, 4);

        let large = run(
            &kernel,
            "e2",
            "display({'text/markdown': 'x' * (4 * 1024 * 1024 + 1), 'text/plain': 'big'}, raw=True)",
            &mut keeper,
        )
        .await;
        assert_eq!(
            large.displays.kept[0].representations[0].media_type,
            DisplayMediaType::TextPlain
        );
        assert_eq!(large.displays.dropped[0].reason, DropReason::TooLarge);
        assert_eq!(large.displays.dropped[0].media_type, "text/markdown");

        keeper.displays.clear();
        let total = run(
            &kernel,
            "e3",
            "for i in range(5):\n    display({'text/plain': str(i) * (4 * 1024 * 1024)}, raw=True)",
            &mut keeper,
        )
        .await;
        assert_eq!(keeper.displays.len(), 4, "sixteen MiB is four of them");
        assert!(
            keeper
                .displays
                .iter()
                .all(|d| d.representations[0].bytes.len() == 4 * 1024 * 1024)
        );
        assert_eq!(total.displays.dropped.len(), 1);
        assert_eq!(total.displays.dropped[0].index, 4);
        assert_eq!(total.displays.dropped[0].reason, DropReason::Total);
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

/// What a hostile kernel's execution came to: its displays, and what the
/// handler was given.
async fn hostile(lab: &Lab, runtime: &Runtime, script: &str) -> (Displays, Vec<Display>) {
    let kernel = lab.scripted(runtime, script).await;
    let mut keeper = Keeper::default();
    let ran = run(&kernel, "e1", "", &mut keeper).await;
    kernel.stop().await;
    (ran.displays, keeper.displays)
}

// A hostile kernel: a representation sent past its bound in pieces each within
// the frame bound is dropped by the host whatever the kernel claimed, and the
// rest kept; pieces for another execution are refused and never kept.
#[test]
fn a_hostile_kernel_s_oversized_and_misattributed_pieces_are_refused() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let (displays, kept) = hostile(
            &lab,
            &runtime,
            "for _ in range(9):\n\
             \x20   send({'type': 'display_chunk', 'execution_id': e, 'index': 0, 'media_type': 'image/png', 'data': 'A' * 700000})\n\
             send({'type': 'display_chunk', 'execution_id': e, 'index': 0, 'media_type': 'text/plain', 'data': 'eA=='})\n\
             send({'type': 'display_data', 'execution_id': e, 'index': 0, 'representations': [{'media_type': 'image/png'}, {'media_type': 'text/plain'}]})\n\
             send({'type': 'display_chunk', 'execution_id': 'another', 'index': 1, 'media_type': 'text/plain', 'data': 'eA=='})\n\
             send({'type': 'display_data', 'execution_id': 'another', 'index': 1, 'representations': [{'media_type': 'text/plain'}]})",
        )
        .await;
        assert_eq!(kept.len(), 1);
        assert_eq!(types(&kept[0]), [DisplayMediaType::TextPlain]);
        assert_eq!(displays.dropped[0].reason, DropReason::TooLarge);
        assert_eq!(displays.foreign, 2);
    });
}

// A hostile kernel: a display_data naming what was never sent, and pieces no
// display_data closes, are refused, and the handler, which would store them, is
// never called.
#[test]
fn a_hostile_kernel_s_unclosed_or_empty_displays_are_refused_and_nothing_kept() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let (displays, kept) = hostile(
            &lab,
            &runtime,
            "send({'type': 'display_data', 'execution_id': e, 'index': 0, 'representations': [{'media_type': 'image/png'}]})\n\
             send({'type': 'display_chunk', 'execution_id': e, 'index': 1, 'media_type': 'text/plain', 'data': 'eA=='})",
        )
        .await;
        assert!(kept.is_empty(), "nothing reached the handler: {kept:?}");
        let refused: Vec<(u32, &str)> = displays
            .refused
            .iter()
            .map(|r| (r.index, r.why.as_str()))
            .collect();
        assert_eq!(
            refused,
            [
                (0, "it named representations it sent no pieces of"),
                (1, "its pieces were sent and no display_data closed it")
            ]
        );
    });
}

// A hostile kernel: one piece larger than a frame is a broken channel, the
// execution's outcome lost with it, and nothing of the display kept.
#[test]
fn a_piece_larger_than_a_frame_breaks_the_channel_and_keeps_nothing() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab
            .scripted(
                &runtime,
                "send({'type': 'display_chunk', 'execution_id': e, 'index': 0, 'media_type': 'image/png', 'data': 'A' * (2 * 1024 * 1024)})\n\
                 send({'type': 'display_data', 'execution_id': e, 'index': 0, 'representations': [{'media_type': 'image/png'}]})",
            )
            .await;
        let mut keeper = Keeper::default();
        let ran = kernel
            .execute("e1", "", Duration::from_secs(30), None, &mut keeper)
            .await;
        assert!(
            matches!(ran, Err(KernelError::Channel(_))),
            "{:?}",
            ran.map(|e| e.displays)
        );
        assert!(keeper.displays.is_empty());
        kernel.stop().await;
    });
}

// A final value whose other forms the channel cannot carry, JSON nested past
// the interpreter's depth or metadata holding a lone surrogate, is the kernel's
// failure and never the code's: the execution ends as it came to, the form that
// cannot be read is dropped and named, and the kernel and its namespace go on.
#[test]
fn a_final_value_whose_forms_cannot_be_encoded_ends_its_execution_and_keeps_the_kernel() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let deep = run(
            &kernel,
            "e1",
            "x = 1\n\
             class Deep:\n\
             \x20   def _repr_json_(self):\n\
             \x20       v = []\n\
             \x20       for _ in range(200000):\n\
             \x20           v = [v]\n\
             \x20       return v\n\
             \x20   def __repr__(self):\n\
             \x20       return 'Deep()'\n\
             Deep()",
            &mut keeper,
        )
        .await;
        assert_eq!(deep.result.as_deref(), Some("Deep()"));
        let dropped: Vec<(&str, DropReason)> = deep
            .displays
            .dropped
            .iter()
            .map(|d| (d.media_type.as_str(), d.reason))
            .collect();
        assert_eq!(dropped, [("application/json", DropReason::Unreadable)]);
        assert_eq!(types(&keeper.displays[0]), [DisplayMediaType::TextPlain]);

        let surrogate = run(
            &kernel,
            "e2",
            "class Named:\n\
             \x20   def _repr_mimebundle_(self, include=None, exclude=None):\n\
             \x20       return ({'text/html': '<b>m</b>', 'text/plain': 'm'}, {'text/html': {'k': '\\udcff'}})\n\
             \x20   def __repr__(self):\n\
             \x20       return 'Named()'\n\
             Named()",
            &mut keeper,
        )
        .await;
        assert_eq!(surrogate.result.as_deref(), Some("Named()"));
        assert_eq!(
            types(&keeper.displays[1]),
            [DisplayMediaType::TextHtml, DisplayMediaType::TextPlain],
            "the HTML kept, without the metadata the channel cannot carry"
        );

        let kept = run(&kernel, "e3", "x", &mut keeper).await;
        assert_eq!(kept.result.as_deref(), Some("1"), "the kernel and its namespace went on");
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

// One representation the channel cannot carry, its media type's name holding a
// lone surrogate, is dropped as unreadable and named, and the rest of the
// display is kept; metadata the channel cannot carry is no metadata, its
// representation kept.
#[test]
fn one_unencodable_representation_is_dropped_as_unreadable_and_the_rest_kept() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let ran = run(
            &kernel,
            "e1",
            &format!(
                "import base64\n\
                 class Mixed:\n\
                 \x20   def _repr_mimebundle_(self, include=None, exclude=None):\n\
                 \x20       return {{'text/html': '<b>m</b>', 'application/x\\udcff': 'z', 'text/plain': 'mixed'}}\n\
                 display(Mixed())\n\
                 display({{'image/png': base64.b64decode('{PNG}'), 'text/plain': 'p'}}, raw=True, \
                 metadata={{'image/png': {{'filename': 'a\\udcff'}}}})\n\
                 print('after')"
            ),
            &mut keeper,
        )
        .await;
        assert_eq!(ran.stdout, "after\n", "{ran:?}");
        assert_eq!(keeper.displays.len(), 2, "{:?}", ran.displays);
        assert_eq!(
            types(&keeper.displays[0]),
            [DisplayMediaType::TextHtml, DisplayMediaType::TextPlain]
        );
        assert_eq!(
            types(&keeper.displays[1]),
            [DisplayMediaType::ImagePng, DisplayMediaType::TextPlain]
        );
        assert_eq!(bytes_of(&keeper.displays[1], DisplayMediaType::ImagePng), png());
        let dropped: Vec<(u32, &str, DropReason)> = ran
            .displays
            .dropped
            .iter()
            .map(|d| (d.index, d.media_type.as_str(), d.reason))
            .collect();
        assert_eq!(dropped, [(0, "application/x?", DropReason::Unreadable)]);
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

// An image given as base64 text wrapped in line breaks, as `base64.encodebytes`
// and a notebook's stored outputs give it, is read and kept; text outside the
// alphabet is still unreadable.
#[test]
fn base64_image_text_with_line_breaks_is_kept_and_other_junk_is_unreadable() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let ran = run(
            &kernel,
            "e1",
            &format!(
                "import base64\n\
                 png = base64.b64decode('{PNG}')\n\
                 wrapped = base64.encodebytes(png * 3).decode()\n\
                 assert '\\n' in wrapped.strip()\n\
                 display({{'image/png': wrapped, 'text/plain': 'p'}}, raw=True)\n\
                 display({{'image/png': 'not base64!', 'text/plain': 'q'}}, raw=True)"
            ),
            &mut keeper,
        )
        .await;
        assert_eq!(
            types(&keeper.displays[0]),
            [DisplayMediaType::ImagePng, DisplayMediaType::TextPlain]
        );
        assert_eq!(
            bytes_of(&keeper.displays[0], DisplayMediaType::ImagePng),
            png().repeat(3)
        );
        assert_eq!(types(&keeper.displays[1]), [DisplayMediaType::TextPlain]);
        let dropped: Vec<(u32, &str, DropReason)> = ran
            .displays
            .dropped
            .iter()
            .map(|d| (d.index, d.media_type.as_str(), d.reason))
            .collect();
        assert_eq!(dropped, [(1, "image/png", DropReason::Unreadable)]);
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

// A media type's name the code made, line breaks and an escape in it, reaches
// the host with each whitespace or control character `?`, so it cannot add a
// line the host would seem to have written.
#[test]
fn a_left_out_media_type_reaches_the_host_without_a_line_break_or_control_character() {
    let runtime = runtime();
    let lab = Lab::new();
    rt().block_on(async {
        let kernel = lab.kernel(&runtime).await;
        let mut keeper = Keeper::default();
        let ran = run(
            &kernel,
            "e1",
            "display({'x\\ndisplay 0: image/png (4096 bytes, artifact_x)\\u001b[2J': '', \
             'text/plain': 'p'}, raw=True)",
            &mut keeper,
        )
        .await;
        let dropped = &ran.displays.dropped;
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert_eq!(dropped[0].reason, DropReason::MediaType);
        assert_eq!(
            dropped[0].media_type,
            "x?display?0:?image/png?(4096?bytes,?artifact_x)?[2J"
        );
        kernel.shutdown(Duration::from_secs(5)).await;
    });
}

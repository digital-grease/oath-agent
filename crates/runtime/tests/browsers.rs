//! An agent's browser, as its turn has it: what it serves itself it opens and works with nobody
//! asked; a site of the web is asked about before the list that goes there begins, and one a page
//! leads to while its page is held; what is done on a page of the web is a call of its own; and
//! the browser goes with its agent's work.
//!
//! Each needs a Chromium or one made from it, and passes over a host with none, saying so. The web
//! is a server of the test's, its names answered by the test's resolver.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::capability::{ApprovalResolution, ApprovalStatus};
use oath_core::event::DomainEvent;
use oath_core::ids::SessionId;
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::egress::seam::{MappedConnector, ScriptedResolver};
use oath_runtime::browsers::BrowserSettings;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::approval;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// A page the agent serves: a form whose button says what was typed.
const SERVE: &str = r#"
import http.server
PAGE = b"""<!doctype html><title>Notes</title><h1>Notes</h1>
<label>Note <input id=note></label>
<button onclick="said.textContent = 'kept: ' + note.value">Keep</button><p id=said></p>
<a href="http://shop.example/">Shop</a>"""
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("content-type", "text/html"); self.end_headers()
        self.wfile.write(PAGE)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 8123), Page).serve_forever()
"#;

/// The address each of the test's names answers, which its connector takes to its server.
const PUBLIC: &str = "93.184.215.14";

/// Whether there is a browser here to test with.
#[allow(clippy::print_stderr)]
fn there_is_none() -> bool {
    match oath_execution::browser::Browser::find(None) {
        Ok(_) => false,
        Err(why) => {
            assert!(
                std::env::var_os("OATH_TEST_BROWSER").is_none(),
                "a browser is asked for here: {why}"
            );
            eprintln!("passed over: {why}");
            true
        }
    }
}

/// The web: each host's page at every address of its, and what it was asked, first line and body.
struct Web {
    at: SocketAddr,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Web {
    fn serving(pages: BTreeMap<&'static str, &'static str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&asked);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (pages, kept) = (pages.clone(), Arc::clone(&kept));
                std::thread::spawn(move || {
                    let mut buffer = vec![0; 64 * 1024];
                    let Ok(read) = stream.read(&mut buffer) else {
                        return;
                    };
                    let said = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    let host = said
                        .lines()
                        .find_map(|line| {
                            line.to_lowercase()
                                .strip_prefix("host: ")
                                .map(str::to_owned)
                        })
                        .unwrap_or_default();
                    let line = said.lines().next().unwrap_or_default().to_owned();
                    if !line.contains("favicon") {
                        kept.lock().unwrap().push(format!("{host} {line}"));
                    }
                    let page = pages.get(host.as_str()).copied().unwrap_or("nothing");
                    let kind = if page.starts_with("<svg") {
                        "image/svg+xml"
                    } else {
                        "text/html"
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\
                         connection: close\r\n\r\n{page}",
                        page.len()
                    );
                });
            }
        });
        Self { at, asked }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

/// A picture, for the hosts a page loads one from.
const DOT: &str = "<svg xmlns='http://www.w3.org/2000/svg' width='1' height='1'/>";

/// The two sites the tests go to: a shop, whose button is pressed, whose form is sent and which
/// links to the other.
fn shop() -> Web {
    Web::serving(BTreeMap::from([
        (
            "shop.example",
            "<!doctype html><title>Shop</title><h1>Shop</h1>\
             <button onclick=\"said.textContent = 'put in the basket'\">Buy</button><p id=said></p>\
             <a href=\"http://bank.example/pay\">Pay</a>",
        ),
        (
            "bank.example",
            "<!doctype html><title>Bank</title><h1>Bank</h1><button>Confirm</button>",
        ),
        (
            "desk.example",
            "<!doctype html><title>Desk</title>\
             <label>Report <input type=file onchange=\"this.files[0].text().then((t) => \
             said.textContent = 'has ' + t)\"></label><p id=said></p>\
             <img id=seen><script>\
             const ask = (host) => new Promise((done) => { seen.onload = () => done(host + ' seen'); \
               seen.onerror = () => done(host + ' not seen'); \
               seen.src = 'http://' + host + '/dot.svg?' + Math.random(); });</script>",
        ),
        ("cdn.example", DOT),
        ("elsewhere.example", DOT),
    ]))
}

struct Lab {
    _dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<FixedClock>,
    runtime: Arc<InProcessSessionRuntime>,
}

impl Lab {
    fn new(turns: &[Value], web: Option<&Web>, settings: BrowserSettings) -> Self {
        Self::with_python(turns, false, web, settings)
    }

    fn with_python(
        turns: &[Value],
        python: bool,
        web: Option<&Web>,
        settings: BrowserSettings,
    ) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        for (path, words) in [
            ("notes.txt", "a project\n"),
            ("report.txt", "all is well"),
            (".env", "KEY=theirs"),
            (
                "docs/index.html",
                "<!doctype html><title>Docs</title><p id=p></p><script src=say.js></script>",
            ),
            (
                "docs/say.js",
                "fetch('/.env').then((had) => p.textContent = 'ours, and ' + had.status)",
            ),
        ] {
            let path = dir.path().join("workspace").join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, words).unwrap();
        }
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
        let mut config = RuntimeConfig::new(
            dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns, "structured_output": true }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_browser(settings)
        .with_state_dir(dir.path().join("state"))
        .with_egress_forwarder(crate::extension_network::test_forwarder())
        .with_egress_root(dir.path().join("run/egress"));
        if python {
            let data = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
            oath_runtime::python::install(&data)
                .expect("the managed Python runtime provisions (needs uv, and the network once)");
            config = config.with_python(data);
        }
        if let Some(web) = web {
            let public: IpAddr = PUBLIC.parse().unwrap();
            let resolver = [
                "shop.example",
                "bank.example",
                "desk.example",
                "cdn.example",
                "elsewhere.example",
            ]
            .iter()
            .fold(ScriptedResolver::new(), |resolver, name| {
                resolver.answering(name, vec![vec![public]])
            });
            let connector = MappedConnector::new().standing((public, 80).into(), web.at);
            config = config.with_egress_seam(Arc::new(resolver), Arc::new(connector));
        }
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            clock.clone(),
            config,
        )
        .unwrap();
        Self {
            _dir: dir,
            db,
            writer,
            clock,
            runtime: Arc::new(runtime),
        }
    }

    async fn session(&self) -> SessionId {
        self.runtime.create_session("look at it").await.unwrap()
    }

    async fn turn(&self, session: SessionId) -> LoopOutcome {
        self.runtime
            .prompt(session, "look at it", Cancellation::new())
            .await
            .unwrap()
            .outcome
    }

    fn events(&self, session: SessionId) -> Vec<DomainEvent> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
            .into_iter()
            .map(|event| event.payload)
            .collect()
    }

    /// What each call of `tool` came to, in order.
    fn told(&self, session: SessionId, tool: &str) -> Vec<(OperationStatus, String)> {
        let events = self.events(session);
        events
            .iter()
            .filter_map(|event| match event {
                DomainEvent::ToolCallRequested(asked) if asked.tool_name == tool => {
                    Some(asked.operation_id)
                }
                _ => None,
            })
            .filter_map(|id| {
                events.iter().find_map(|event| match event {
                    DomainEvent::OperationCompleted(done) if done.operation_id == id => Some((
                        OperationStatus::Completed,
                        match &done.observation {
                            oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
                            other => format!("{other:?}"),
                        },
                    )),
                    DomainEvent::OperationFailed(failed) if failed.operation_id == id => {
                        Some((OperationStatus::Failed, failed.error.clone()))
                    }
                    _ => None,
                })
            })
            .collect()
    }

    /// Every question asked of the session's person, and what became of it.
    fn questions(&self, session: SessionId) -> Vec<(String, ApprovalStatus)> {
        let reader = self.db.reader().unwrap();
        self.events(session)
            .iter()
            .filter_map(|event| match event {
                DomainEvent::ApprovalRequested(asked) => {
                    approval::get(&reader, asked.approval_id).unwrap()
                }
                _ => None,
            })
            .map(|asked| (asked.reason, asked.status))
            .collect()
    }

    /// Answer what is asked now, as a client would.
    fn answer(&self, session: SessionId, answer: ApprovalResolution) {
        let desk = oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone(),
        );
        for asked in
            approval::list_pending_for_session(&self.db.reader().unwrap(), session).unwrap()
        {
            desk.resolve(asked.id, answer, LOCAL_USER).unwrap();
        }
    }

    /// Its agent's task read data its person marked private.
    fn taint(&self, session: SessionId) {
        use oath_core::time::Clock as _;
        let task_id = oath_store::repository::session::get(&self.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let extension = crate::program_calls::records::extension(
            oath_core::ids::ExtensionId::generate(),
            self.clock.now(),
        );
        let taint = oath_core::task::TaskTaint {
            task_id,
            kind: oath_core::task::TaintKind::PrivateData,
            integration_id: extension.id,
            operation_id: None,
            from_task_id: None,
            tainted_at: self.clock.now(),
        };
        self.writer
            .commit(
                oath_core::event::NewEvent::builder(
                    oath_core::event::StreamRef::task(task_id),
                    self.clock.now(),
                    DomainEvent::TaskTainted(oath_core::event::TaskTainted::from(&taint)),
                )
                .build(),
                vec![
                    oath_store::StateMutation::RecordExtension(Box::new(extension)),
                    oath_store::StateMutation::InsertTaskTaint(taint),
                ],
            )
            .unwrap();
    }

    /// Someone beside the turn who answers the next question with `answer`.
    fn person(
        self: &Arc<Self>,
        session: SessionId,
        answer: ApprovalResolution,
    ) -> tokio::task::JoinHandle<()> {
        let lab = Arc::clone(self);
        tokio::spawn(async move {
            for _ in 0..600 {
                let waits = !approval::list_pending_for_session(&lab.db.reader().unwrap(), session)
                    .unwrap()
                    .is_empty();
                if waits {
                    lab.answer(session, answer);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("no question was asked");
        })
    }

    fn runs(&self, session: SessionId) -> Vec<oath_core::browser::BrowserRun> {
        oath_store::repository::browser::list_for_session(&self.db.reader().unwrap(), session)
            .unwrap()
    }
}

fn call(name: &str, arguments: &Value) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                        "arguments": arguments.to_string() }] })
}

fn say(text: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn serve() -> Value {
    call(
        "process.start",
        &json!({ "argv": ["/usr/bin/python3", "-c", SERVE] }),
    )
}

fn steps(steps: Value) -> Value {
    call("browser", &json!({ "steps": steps }))
}

// What an agent serves itself it opens, works and checks, with nobody asked; it is told what each
// step came to and what it can act on; and its browser is there for the next list, and goes with
// its session, each run and where it went recorded.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_works_the_page_it_serves_with_nobody_asked() {
    if there_is_none() {
        return;
    }
    let lab = Lab::new(
        &[
            serve(),
            steps(json!([
                { "do": "navigate", "url": "localhost:8123" },
                { "do": "wait", "until": { "text": "Notes" } }
            ])),
            steps(json!([
                { "do": "find", "query": "note field" },
                { "do": "left_click", "ref": "ref_1" },
                { "do": "type", "text": "milk" },
                { "do": "key", "keys": "Tab Enter" },
                { "do": "expect", "text": "kept: milk", "no_errors": true },
                { "do": "expect", "text": "kept: bread", "within": 0 },
                { "do": "screenshot" }
            ])),
            say("it keeps notes"),
        ],
        None,
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    // The server takes a moment to listen: the first page is opened again until it does.
    assert_eq!(lab.turn(session).await, LoopOutcome::TurnComplete);
    let told = lab.told(session, "browser");
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(
        told[0].1.contains("In view now, to be acted on:"),
        "{}",
        told[0].1
    );
    assert!(told[0].1.contains("button \"Keep\" [ref_"), "{}", told[0].1);
    assert_eq!(told[1].0, OperationStatus::Completed);
    for has in ["5 expect: ", "6 expect: ", "(1 step after it not done)"] {
        assert!(told[1].1.contains(has), "{has}: {}", told[1].1);
    }
    assert!(!told[1].1.contains("screenshot"), "{}", told[1].1);
    assert!(lab.questions(session).is_empty(), "nobody is asked");
    let went: Vec<String> = lab
        .events(session)
        .into_iter()
        .filter_map(|event| match event {
            DomainEvent::BrowserNavigated(to) => Some(format!("{} {}", to.tab, to.address)),
            _ => None,
        })
        .collect();
    assert_eq!(went, ["tab-1 http://localhost:8123/"]);
    let runs = lab.runs(session);
    assert_eq!(runs.len(), 1);
    assert!(runs[0].ended_at.is_none());
    // What the host found of its checks: of this page one did not hold, so none is good for it.
    let checks = oath_store::repository::browser::checks_for_task(
        &lab.db.reader().unwrap(),
        runs[0].task_id,
    )
    .unwrap();
    let checks: Vec<_> = checks
        .iter()
        .map(|(checks, _)| (checks.page.as_str(), checks.held))
        .collect();
    assert_eq!(checks, [("localhost:8123", false)]);
    lab.runtime
        .close_session(LOCAL_USER, session, &Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        lab.runs(session)[0].end_reason,
        Some(oath_core::browser::BrowserEndReason::Finished)
    );
}

// A site is asked about before anything of the list is done, by the site, what is below its name
// and what is to be done there; answered, the list is done, each press on it a call of its own;
// and going on there asks nobody again until the browser has left.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_is_asked_about_before_its_list_begins_and_not_again_while_it_is_there() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            steps(json!([
                { "do": "navigate", "url": "http://shop.example/" },
                { "do": "find", "query": "Buy" }
            ])),
            steps(json!([
                { "do": "left_click", "ref": "ref_1" },
                { "do": "expect", "text": "put in the basket" }
            ])),
            say("bought"),
        ],
        Some(&web),
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    assert_eq!(
        web.asked(),
        Vec::<String>::new(),
        "nothing is asked of it yet"
    );
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 1, "{questions:?}");
    assert_eq!(
        questions[0].0,
        "its browser would go to shop.example and what is below that name, until it leaves there \
         (network.connect); its steps: navigate http://shop.example/, find \"Buy\""
    );
    lab.answer(session, ApprovalResolution::AllowedOnce);
    let went_on = lab
        .runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(went_on.outcome, LoopOutcome::TurnComplete);
    let told = lab.told(session, "browser");
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(
        told[0].1.contains("button \"Buy\" [ref_1]"),
        "{}",
        told[0].1
    );
    assert!(told[1].1.contains("2 expect: "), "{}", told[1].1);
    assert!(!told[1].1.contains("not"), "{}", told[1].1);
    assert_eq!(lab.questions(session).len(), 1, "asked once");
    let done = lab.told(session, "browser.do");
    assert_eq!(done.len(), 1, "a press on the web is a call of its own");
    assert_eq!(web.asked(), ["shop.example GET / HTTP/1.1"]);
    // Its words are its own, and are kept as such.
    let evidence: Vec<_> = lab
        .events(session)
        .into_iter()
        .filter_map(|event| match event {
            DomainEvent::OperationCompleted(done) => done.evidence_authority,
            _ => None,
        })
        .collect();
    assert_eq!(
        evidence,
        [oath_core::authority::EvidenceAuthority::ExternalSource]
    );
}

// Where a press leads to a site nobody was asked about, its page is held while its person is; said
// yes to it goes on, and said no to it stays, and the list ends there.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_leads_to_another_site_is_held_until_its_person_answers() {
    if there_is_none() {
        return;
    }
    for (answer, says) in [
        (ApprovalResolution::AllowedOnce, "button \"Confirm\""),
        (ApprovalResolution::Denied, "the person asked denied it"),
    ] {
        let web = shop();
        let lab = Arc::new(Lab::new(
            &[
                steps(json!([
                    { "do": "navigate", "url": "http://shop.example/" },
                    { "do": "find", "query": "Pay" },
                ])),
                steps(json!([{ "do": "left_click", "ref": "ref_1" }, { "do": "read_page" }])),
                say("looked"),
            ],
            Some(&web),
            BrowserSettings::default(),
        ));
        let session = lab.session().await;
        assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
        lab.answer(session, ApprovalResolution::AllowedOnce);
        let person = lab.person(session, answer);
        lab.runtime
            .resume(session, Cancellation::new())
            .await
            .unwrap();
        person.await.unwrap();
        let told = lab.told(session, "browser");
        assert!(told[1].1.contains(says), "{}", told[1].1);
        let questions = lab.questions(session);
        assert_eq!(questions.len(), 2, "{questions:?}");
        assert!(
            questions[1].0.contains("would go to bank.example")
                && questions[1]
                    .0
                    .ends_with("at http://bank.example/pay: read_page"),
            "{}",
            questions[1].0
        );
        let asked = web.asked();
        assert_eq!(
            asked.iter().any(|asked| asked.starts_with("bank.example")),
            answer == ApprovalResolution::AllowedOnce,
            "{asked:?}"
        );
    }
}

// A page of the agent's own goes nowhere on the web by itself, whoever pressed it.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_of_the_agents_own_does_not_lead_to_the_web() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            serve(),
            steps(json!([
                { "do": "navigate", "url": "localhost:8123" },
                { "do": "find", "query": "Shop link" }
            ])),
            steps(json!([{ "do": "left_click", "ref": "ref_1" }])),
            say("it leads away"),
        ],
        Some(&web),
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::TurnComplete);
    let told = lab.told(session, "browser");
    assert!(
        told[1]
            .1
            .contains("a page of your own does not go to the web"),
        "{}",
        told[1].1
    );
    assert!(lab.questions(session).is_empty() && web.asked().is_empty());
}

// One nobody uses is ended, and what comes next is told that its pages went with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_nobody_uses_is_ended_and_the_next_step_says_so() {
    if there_is_none() {
        return;
    }
    let lab = Lab::new(
        &[
            serve(),
            steps(json!([{ "do": "navigate", "url": "localhost:8123" }])),
            say("looked"),
            steps(json!([{ "do": "read_page" }])),
            say("gone"),
        ],
        None,
        BrowserSettings {
            idle: Duration::from_millis(200),
            ..BrowserSettings::default()
        },
    );
    let session = lab.session().await;
    lab.turn(session).await;
    for _ in 0..100 {
        if lab.runs(session)[0].ended_at.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        lab.runs(session)[0].end_reason,
        Some(oath_core::browser::BrowserEndReason::Idle)
    );
    lab.turn(session).await;
    let told = lab.told(session, "browser");
    assert!(
        told[1].1.contains("open one with navigate"),
        "{}",
        told[1].1
    );
}

// An agent whose task holds data its person marked private is asked about again by each list that
// would do something at a site, though the browser is there and was let: once, by what is to be done,
// and not again for each step of it.
#[tokio::test(flavor = "multi_thread")]
async fn with_private_data_read_each_list_that_acts_on_a_site_is_asked_about_once() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            steps(json!([
                { "do": "navigate", "url": "http://shop.example/" },
                { "do": "find", "query": "Buy" }
            ])),
            say("there"),
            steps(json!([{ "do": "get_page_text" }])),
            steps(json!([
                { "do": "left_click", "ref": "ref_1" },
                { "do": "key", "keys": "Tab" },
                { "do": "expect", "text": "put in the basket" }
            ])),
            say("bought"),
        ],
        Some(&web),
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    lab.turn(session).await;
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    lab.taint(session);
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    // Reading what is there sends nothing.
    assert_eq!(lab.told(session, "browser").len(), 2);
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 2, "{questions:?}");
    assert!(
        questions[1]
            .0
            .contains("its steps: left_click ref_1, key Tab, expect \"put in the basket\""),
        "{}",
        questions[1].0
    );
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(lab.questions(session).len(), 2, "asked once for the list");
    let done = lab.told(session, "browser.do");
    assert_eq!(done.len(), 2, "{done:?}");
    assert!(
        done.iter()
            .all(|(status, _)| *status == OperationStatus::Completed),
        "{done:?}"
    );
}

// Code has the same browser as the tool: it is told of each step apart, and what a page it serves
// says is as its commands' output is.
#[tokio::test(flavor = "multi_thread")]
async fn python_works_the_same_browser_step_by_step() {
    if there_is_none() {
        return;
    }
    let code = r#"
from oath import browser
came = await browser.run([
    {"do": "navigate", "url": "localhost:8123"},
    {"do": "find", "query": "note"},
    {"do": "expect", "text": "no such words", "within": 0},
    {"do": "screenshot"},
])
print(came.ok, [(s.do, s.done) for s in came.steps], "Note" in came.steps[1].told, came.outside)
"#;
    let lab = Lab::with_python(
        &[
            serve(),
            steps(json!([{ "do": "navigate", "url": "localhost:8123" }])),
            call("python.execute", &json!({ "code": code })),
            say("checked"),
        ],
        true,
        None,
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::TurnComplete);
    let told = lab.told(session, "python.execute");
    assert!(
        told[0]
            .1
            .contains("False [('navigate', True), ('find', True), ('expect', False)] True False"),
        "{}",
        told[0].1
    );
    assert_eq!(lab.runs(session).len(), 1, "one browser for both");
}

// An explorer opens pages and reads them, its person asked about each site, and presses nothing:
// a list that would is refused before any of it is done. Its browser goes with its work.
#[tokio::test(flavor = "multi_thread")]
async fn an_explorer_reads_pages_and_presses_nothing() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            call(
                "agents.delegate",
                &json!({ "profile": "explorer", "objective": "read the shop's page",
                         "success_criteria": ["it is read"], "budget": { "max_calls": 6 } }),
            ),
            call("agents.join", &json!({})),
            steps(json!([
                { "do": "navigate", "url": "http://shop.example/" },
                { "do": "left_click", "x": 5, "y": 5 }
            ])),
            steps(json!([
                { "do": "navigate", "url": "http://shop.example/" },
                { "do": "get_page_text" }
            ])),
            say("it sells things"),
            say("it is a shop"),
        ],
        Some(&web),
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    let outcome = lab.turn(session).await;
    let told = lab.told(session, "browser");
    assert_eq!(
        outcome,
        LoopOutcome::Waiting,
        "{told:?} {:#?}",
        lab.events(session)
    );
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].0 == OperationStatus::Failed && told[0].1.contains("browser.act"),
        "{told:?}"
    );
    assert!(web.asked().is_empty());
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    let told = lab.told(session, "browser");
    assert!(told[1].1.contains("Shop"), "{told:?}");
    for _ in 0..100 {
        if lab.runs(session)[0].ended_at.is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("its browser went on without it");
}

// A page of the project is opened as any of its files is read, with nobody asked, and what it asks
// for is given it but for what may hold a secret; one that may, named to be opened, is asked about
// as any read of it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_of_the_project_is_opened_and_its_secrets_are_not_given_to_it() {
    if there_is_none() {
        return;
    }
    let lab = Lab::new(
        &[
            steps(json!([
                { "do": "open_file", "path": "docs/index.html" },
                { "do": "expect", "text": "ours, and 403" },
                { "do": "save", "what": "pdf" }
            ])),
            call(
                "exec",
                &json!({ "argv": ["/bin/sh", "-c", "head -c 4 /tmp/index.pdf"] }),
            ),
            steps(json!([{ "do": "open_file", "path": ".env" }])),
        ],
        None,
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    let told = lab.told(session, "browser");
    assert!(told[0].1.contains("2 expect: it holds"), "{}", told[0].1);
    assert!(
        told[0].1.contains("kept index.pdf") && told[0].1.contains("at /tmp/index.pdf"),
        "{}",
        told[0].1
    );
    // Its commands find it.
    assert!(lab.told(session, "exec")[0].1.contains("%PDF"));
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 1, "{questions:?}");
    assert!(
        questions[0].0.contains("`browser` would read .env"),
        "{}",
        questions[0].0
    );
}

// A page of the web is given a file of the project as its person let the agent go there; what a
// script of the agent's finds in one goes to no host the page had not, until that page is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_in_a_page_of_the_web_sends_nothing_to_a_host_it_had_not() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            steps(json!([
                { "do": "navigate", "url": "http://desk.example/" },
                { "do": "find", "query": "Report" },
                { "do": "file_upload", "ref": "ref_1", "paths": ["report.txt"] },
                { "do": "expect", "text": "has all is well" },
                { "do": "javascript_exec", "code": "await ask('desk.example')" },
                { "do": "javascript_exec", "code": "await ask('elsewhere.example')" },
                { "do": "navigate", "url": "http://desk.example/again" },
                { "do": "find", "query": "Report" }
            ])),
            say("sent"),
        ],
        Some(&web),
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    lab.turn(session).await;
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    let told = lab.told(session, "browser")[0].1.clone();
    assert!(told.contains("4 expect: it holds"), "{told}");
    assert!(
        told.contains("desk.example not seen"),
        "it serves no picture: {told}"
    );
    assert!(told.contains("elsewhere.example not seen"), "{told}");
    let asked = web.asked();
    assert!(
        !asked.iter().any(|asked| asked.starts_with("elsewhere")),
        "nothing went there: {asked:?}"
    );
    assert!(
        asked.iter().any(|asked| asked.contains("GET /again")),
        "{asked:?}"
    );
}

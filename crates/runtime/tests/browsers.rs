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
use oath_runtime::browsers::{BrowserSettings, SITE_SIGN_INS, Sites};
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
<button onclick="fetch('http://cdn.example/dot.svg', {mode: 'no-cors'}).then(() => said.textContent = 'it came', () => said.textContent = 'none came')">Picture</button>
<a href="http://shop.example/">Shop</a> <a href="http://pay.example/">Pay</a>"""
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("content-type", "text/html"); self.end_headers()
        self.wfile.write(PAGE)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 8123), Page).serve_forever()
"#;

/// The address each of the test's names answers, which its connector takes to its server.
const PUBLIC: &str = "93.184.215.14";

/// The profile a command that was killed as somebody signed in left in every lab.
const LEFT: &str = "state/signing-in/77";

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
        (
            "club.example",
            "<!doctype html><title>Club</title><h1>Club</h1><p>hello <b id=who></b></p>\
             <button onclick=\"send('/posts', 'words=hi')\">Post</button><p id=said></p><script>\
             who.textContent = (document.cookie.match(/who=(\\w+)/) || [])[1] || 'nobody';\
             document.cookie = 'turn=next; max-age=9999; path=/';\
             const send = (to, body) => fetch(to, { method: 'POST', body })\
               .then(() => said.textContent = 'posted', () => said.textContent = 'was refused');\
             </script>",
        ),
        (
            "later.example",
            "<!doctype html><title>Later</title><button onclick=\"setTimeout(() => \
             fetch('/orders', { method: 'POST', body: 'n=1' }), 3000)\">Order</button>",
        ),
        (
            "phone.example",
            "<!doctype html><title>Phone</title><p>say yes on your phone</p><script>\
             setTimeout(() => localStorage.setItem('session_token', 'b7f3c9d1' + Math.random()), 500)</script>",
        ),
        (
            "nas.local",
            "<!doctype html><title>NAS</title><iframe srcdoc='<p>the disks are well</p>\
             <img src=http://nas.local/dot.svg>'></iframe>",
        ),
        (
            "evil.example",
            "<!doctype html><title>Evil</title><form action=http://nas.local/apply method=post>\
             <input name=x value=1></form><script>\
             setTimeout(() => document.forms[0].submit(), 500)</script>",
        ),
        (
            "pay.example",
            "<!doctype html><title>Pay</title><iframe></iframe><script>\
             const inside = document.querySelector('iframe').contentWindow;\
             inside.fetch('http://localhost:8123/notes', { method: 'POST', mode: 'no-cors' })\
             .catch(() => 0);</script>",
        ),
        ("cdn.example", DOT),
        ("elsewhere.example", DOT),
    ]))
}

/// No keyring is here, so what is kept is in files.
#[derive(Debug)]
struct NoKeyring;

impl oath_execution::credential::Keyring for NoKeyring {
    fn get(&self, _: &str, _: &str) -> Result<Option<oath_execution::credential::Secret>, String> {
        Err("none".to_owned())
    }
}

impl oath_execution::account::AccountKeyring for NoKeyring {
    fn set(&self, _: &str, _: &str, _: &oath_execution::credential::Secret) -> Result<(), String> {
        Err("none".to_owned())
    }

    fn delete(&self, _: &str, _: &str) -> Result<(), String> {
        Err("none".to_owned())
    }
}

struct Lab {
    dir: crate::scratch::Scratch,
    sites: Sites,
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
        let left = dir.path().join(LEFT);
        std::fs::create_dir_all(&left).unwrap();
        std::fs::set_permissions(&left, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        for file in ["in-use", "Cookies"] {
            std::fs::write(left.join(file), "theirs").unwrap();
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
        let sites = Sites::of(oath_execution::account::SignInStore::new(
            oath_execution::account::StateDirectory::at(dir.path().join("signed-in")),
            Arc::new(NoKeyring),
            SITE_SIGN_INS,
        ));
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
        .with_sites(sites.clone())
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
                "club.example",
                "later.example",
                "phone.example",
                "evil.example",
                "pay.example",
                "cdn.example",
                "elsewhere.example",
            ]
            .iter()
            .fold(ScriptedResolver::new(), |resolver, name| {
                resolver.answering(name, vec![vec![public]])
            });
            let machine: IpAddr = "192.168.77.5".parse().unwrap();
            let resolver = resolver.answering("nas.local", vec![vec![machine]]);
            let connector = MappedConnector::new()
                .standing((public, 80).into(), web.at)
                .standing((machine, 80).into(), web.at);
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
            dir,
            sites,
            db,
            writer,
            clock,
            runtime: Arc::new(runtime),
        }
    }

    /// Its person signed in to the club for their agents.
    fn signs_in(&self) {
        self.signs_in_to("club.example", &[], &[]);
    }

    /// The same, to `site`, `with` others, the machines of theirs being where `machines` says.
    fn signs_in_to(&self, site: &str, with: &[&str], machines: &[&str]) {
        use oath_core::time::Clock as _;
        let keeps = json!({ "cookies": [
            { "name": "who", "value": "ada", "url": format!("http://{site}/"), "path": "/" }
        ] });
        let all = |of: &[&str]| of.iter().map(ToString::to_string).collect::<Vec<_>>();
        self.sites
            .keep(
                site,
                all(with),
                all(machines),
                &serde_json::from_value(keeps).unwrap(),
                oath_execution::account::TokenPlace::Keyring,
                self.clock.now(),
            )
            .unwrap();
    }

    async fn session(&self) -> SessionId {
        self.runtime.create_session("look at it").await.unwrap()
    }

    async fn turn(&self, session: SessionId) -> LoopOutcome {
        self.turn_until(session, Cancellation::new()).await
    }

    async fn turn_until(&self, session: SessionId, stopped: Cancellation) -> LoopOutcome {
        self.runtime
            .prompt(session, "look at it", stopped)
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
            source: oath_core::task::TaintSource::Integration(extension.id),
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

/// Steps done at the club as its person.
fn as_ada(steps: Value) -> Value {
    there_as("club.example", &steps)
}

/// The same, signed in at `site`.
fn there_as(site: &str, steps: &Value) -> Value {
    call("browser", &json!({ "steps": steps, "signed_in": site }))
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

// A page of the agent's own asks others for things, or leads to them, once its person lets it, each
// asked about once; not let, it is told that a rule stopped it and nothing was asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_of_the_agents_own_asks_whom_its_person_lets_it() {
    if there_is_none() {
        return;
    }
    for (answer, shows, asked) in [
        (
            ApprovalResolution::AllowedOnce,
            "expect: it holds",
            vec![
                "cdn.example GET /dot.svg HTTP/1.1",
                "cdn.example GET /dot.svg HTTP/1.1",
            ],
        ),
        (
            ApprovalResolution::Denied,
            "a rule and no fault of the network",
            Vec::new(),
        ),
    ] {
        let web = shop();
        let picture = json!({ "do": "left_click", "element": "button \"Picture\"" });
        let lab = Arc::new(Lab::new(
            &[
                serve(),
                steps(json!([
                    { "do": "navigate", "url": "localhost:8123" },
                    picture,
                    { "do": "expect", "text": "it came" },
                ])),
                steps(json!([picture, { "do": "wait", "seconds": 1 }])),
                steps(json!([{ "do": "left_click", "element": "link \"Shop\"" }])),
                say("looked"),
            ],
            Some(&web),
            BrowserSettings::default(),
        ));
        let session = lab.session().await;
        let person = lab.person(session, answer);
        let turn = {
            let lab = Arc::clone(&lab);
            tokio::spawn(async move { lab.turn(session).await })
        };
        person.await.unwrap();
        lab.person(session, answer).await.unwrap();
        assert_eq!(turn.await.unwrap(), LoopOutcome::TurnComplete);
        let told = lab.told(session, "browser");
        assert!(told[0].1.contains(shows), "{}", told[0].1);
        let questions = lab.questions(session);
        assert_eq!(questions.len(), 2, "one for each host: {questions:?}");
        assert_eq!(
            questions[0].0,
            "its own page at http://localhost:8123/, on which it was told to left_click button \
             \"Picture\", would ask cdn.example and what is below that name for what it is \
             made of, and could send them anything it is given, for as long as that browser runs \
             (network.connect)"
        );
        assert!(questions[1].0.contains("shop.example"), "{questions:?}");
        let mut came = web.asked();
        let shop = came.iter().filter(|line| line.contains("shop.example"));
        assert_eq!(shop.count() == 1, !asked.is_empty(), "{came:?}");
        came.retain(|line| line.contains("cdn.example"));
        assert_eq!(came, asked);
    }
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
        told[1].1.contains("your browser was ended: nobody used it")
            && told[1].1.contains("with navigate"),
        "{}",
        told[1].1
    );
}

// Where as many run as may, one another agent let be makes room and that agent is told; one its
// person has in their hands does not, and whoever waits for it can be stopped.
#[tokio::test(flavor = "multi_thread")]
async fn room_is_made_by_one_nobody_uses_and_waiting_for_it_can_be_stopped() {
    if there_is_none() {
        return;
    }
    let look = || steps(json!([{ "do": "navigate", "url": "http://shop.example/" }]));
    let web = shop();
    let lab = Arc::new(Lab::new(
        &[
            look(),
            say("there"),
            look(),
            say("there too"),
            steps(json!([{ "do": "read_page" }])),
            say("gone"),
            look(),
            say("stopped"),
        ],
        Some(&web),
        BrowserSettings {
            max: 1,
            idle: Duration::from_secs(6),
            ..BrowserSettings::default()
        },
    ));
    let goes = async |session| {
        lab.turn(session).await;
        lab.answer(session, ApprovalResolution::AllowedSession);
        lab.runtime
            .resume(session, Cancellation::new())
            .await
            .unwrap();
    };
    let (first, second) = (lab.session().await, lab.session().await);
    goes(first).await;
    goes(second).await;
    assert_eq!(
        lab.runs(first)[0].end_reason,
        Some(oath_core::browser::BrowserEndReason::Evicted)
    );
    assert!(lab.runs(second)[0].ended_at.is_none());
    lab.turn(first).await;
    let told = lab.told(first, "browser");
    assert!(told[1].1.contains("another agent's was wanted"), "{told:?}");

    let browsers = lab.runtime.browsers().unwrap();
    let theirs = browsers.at_work(Some(second)).await[0].id;
    browsers.take_over(LOCAL_USER, theirs).await.unwrap();
    let stopped = Cancellation::new();
    let turn = {
        let (lab, stopped) = (Arc::clone(&lab), stopped.clone());
        tokio::spawn(async move { lab.turn_until(first, stopped).await })
    };
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!turn.is_finished(), "{:?}", turn.await);
    stopped.cancel();
    tokio::time::timeout(Duration::from_secs(5), turn)
        .await
        .expect("it is stopped as it waits")
        .unwrap();
    assert!(lab.runs(second)[0].ended_at.is_none());
}

// A browser that did not start leaves nothing behind that keeps the next from starting.
#[tokio::test(flavor = "multi_thread")]
async fn one_that_did_not_start_is_started_when_it_is_asked_for_again() {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(real) = oath_execution::browser::Browser::find(None) else {
        return;
    };
    if there_is_none() || !real.program.starts_with("/usr") {
        return;
    }
    let dir = crate::scratch::tempdir().unwrap();
    let program = dir.path().join("a-browser");
    let script = format!(
        "#!/bin/sh\n[ -e \"${{0%/*}}/ready\" ] || exit 1\nexec {} \"$@\"\n",
        real.program.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let opens = || steps(json!([{ "do": "navigate", "url": "localhost:8123" }]));
    let lab = Lab::new(
        &[serve(), opens(), say("it did not"), opens(), say("it did")],
        None,
        BrowserSettings {
            executable: Some(program),
            ..BrowserSettings::default()
        },
    );
    let session = lab.session().await;
    lab.turn(session).await;
    std::fs::write(dir.path().join("ready"), "").unwrap();
    lab.turn(session).await;
    let told = lab.told(session, "browser");
    assert!(!told[0].1.contains("Notes"), "{}", told[0].1);
    assert!(told[1].1.contains("Notes"), "{}", told[1].1);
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
            steps(json!([{ "do": "hover", "ref": "ref_1" }])),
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
    // A pointer that moves over a page tells it of that.
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 2, "{questions:?}");
    assert!(
        questions[1].0.contains("its steps: hover ref_1"),
        "{questions:?}"
    );
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 3, "{questions:?}");
    assert!(
        questions[2]
            .0
            .contains("its steps: left_click ref_1, key Tab, expect \"put in the basket\""),
        "{}",
        questions[2].0
    );
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(lab.questions(session).len(), 3, "asked once for the list");
    let done = lab.told(session, "browser.do");
    assert_eq!(done.len(), 2, "{done:?}");
    assert!(
        done.iter()
            .all(|(status, _)| *status == OperationStatus::Completed),
        "{done:?}"
    );
}

// Where nobody is signed in too, what a page would change after something was done on it is put to
// its person, by what was pressed and what it says.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_at_a_site_of_the_web_is_put_to_its_person_with_what_it_says() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Arc::new(Lab::new(
        &[
            steps(json!([
                { "do": "navigate", "url": "http://club.example/" },
                { "do": "left_click", "element": "button \"Post\"" },
                { "do": "expect", "text": "posted" },
            ])),
            say("posted"),
        ],
        Some(&web),
        BrowserSettings::default(),
    ));
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    lab.answer(session, ApprovalResolution::AllowedOnce);
    let person = lab.person(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    person.await.unwrap();
    let questions = lab.questions(session);
    assert_eq!(
        questions[1].0,
        "the page at http://club.example/, on which it was told to left_click button \"Post\", \
         would POST http://club.example/posts (words \"hi\"; 8 bytes): to club.example and what \
         is below that name (browser.send)"
    );
    let told = lab.told(session, "browser");
    assert!(told[0].1.contains("expect: it holds"), "{}", told[0].1);
}

// Whoever stops the work while they are asked has answered nothing: nothing is sent and nobody is taken
// to be refused, and the same is asked about again as the work goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_while_its_person_is_asked_is_no_answer() {
    if there_is_none() {
        return;
    }
    let picture = json!({ "do": "left_click", "element": "button \"Picture\"" });
    let post = json!({ "do": "left_click", "element": "button \"Post\"" });
    let own = [
        json!({ "do": "navigate", "url": "localhost:8123" }),
        picture,
    ];
    let club = [
        json!({ "do": "navigate", "url": "http://club.example/" }),
        post,
    ];
    for (does, site, asks) in [
        (own, false, "would ask cdn.example"),
        (club, true, "would POST http://club.example/posts"),
    ] {
        let web = shop();
        let does = steps(json!(does));
        let lab = Arc::new(Lab::new(
            &[serve(), does.clone(), does, say("done")],
            Some(&web),
            BrowserSettings::default(),
        ));
        let session = lab.session().await;
        let is_asked = |lab: &Arc<Lab>, times: usize| {
            let lab = Arc::clone(lab);
            async move {
                for _ in 0..600 {
                    let asked = lab.questions(session);
                    let of_it = asked.iter().filter(|(asked, _)| asked.contains(asks));
                    if of_it.count() == times {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                panic!("{:?}", lab.questions(session));
            }
        };
        let stopped = Cancellation::new();
        let turn = {
            let (lab, stopped) = (Arc::clone(&lab), stopped.clone());
            tokio::spawn(async move {
                let mut came = lab.turn_until(session, stopped.clone()).await;
                if site {
                    assert_eq!(came, LoopOutcome::Waiting);
                    lab.answer(session, ApprovalResolution::AllowedSession);
                    came = (lab.runtime.resume(session, stopped).await.unwrap()).outcome;
                }
                came
            })
        };
        is_asked(&lab, 1).await;
        stopped.cancel();
        turn.await.unwrap();
        assert!(
            !web.asked().iter().any(|line| line.contains("POST")),
            "{:?}",
            web.asked()
        );

        let again = {
            let lab = Arc::clone(&lab);
            tokio::spawn(async move { lab.turn(session).await })
        };
        is_asked(&lab, 2).await;
        lab.answer(session, ApprovalResolution::AllowedOnce);
        assert_eq!(again.await.unwrap(), LoopOutcome::TurnComplete);
    }
}

// A tab closed by its name need not be in the browser the steps are done in: what its page would send
// is asked about, and sent, in its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_tab_of_another_browser_is_closed_once_what_it_would_send_was_answered() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Arc::new(Lab::new(
        &[
            serve(),
            steps(json!([
                { "do": "navigate", "url": "http://later.example/" },
                { "do": "left_click", "element": "button \"Order\"" },
                { "do": "navigate", "url": "localhost:8123" },
                { "do": "wait", "seconds": 5 },
                { "do": "close_tab", "tab": "web-1" },
                { "do": "list_tabs" },
            ])),
            say("closed"),
        ],
        Some(&web),
        BrowserSettings::default(),
    ));
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    lab.answer(session, ApprovalResolution::AllowedOnce);
    let person = lab.person(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    person.await.unwrap();
    let questions = lab.questions(session);
    assert!(
        questions[1]
            .0
            .contains("would POST http://later.example/orders"),
        "{questions:?}"
    );
    let told = lab.told(session, "browser").remove(0).1;
    assert!(told.contains("web-1 is closed"), "{told}");
    assert!(told.contains("/orders: sent"), "{told}");
    let orders = web.asked();
    let orders = orders.iter().filter(|line| line.contains("POST /orders"));
    assert_eq!(orders.count(), 1);
}

/// A page of a machine of a person's own network by a certificate it made itself: where, and the
/// certificate's digest as a browser writes it. None where this one is on no such network.
/// Another certificate is shown for it once `is_another` is set.
async fn a_box_of_their_own(
    is_another: Arc<std::sync::atomic::AtomicBool>,
) -> Option<(SocketAddr, String)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    // Nothing is sent: it only says which address of this machine's leads out.
    let leads = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    leads.connect("192.0.2.1:9").ok()?;
    let own = leads.local_addr().ok()?.ip();
    if !oath_core::address::on_own_network(own) {
        return None;
    }
    let made = |_| rcgen::generate_simple_self_signed([own.to_string()]).unwrap();
    let [theirs, anothers] = [(), ()].map(made);
    let digest: Vec<String> = ring::digest::digest(&ring::digest::SHA256, theirs.cert.der())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let [theirs, anothers] = [theirs, anothers].map(|made| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key.into())
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    });
    let listener = tokio::net::TcpListener::bind((own, 0)).await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let is_another = is_another.load(std::sync::atomic::Ordering::SeqCst);
            let secure = if is_another {
                anothers.clone()
            } else {
                theirs.clone()
            };
            tokio::spawn(async move {
                let Ok(mut stream) = secure.accept(stream).await else {
                    return;
                };
                let mut asked = [0; 8 * 1024];
                let _ = stream.read(&mut asked).await;
                let page = "<!doctype html><title>Box</title><h1>Your files</h1>";
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Some((at, digest.join(":")))
}

// A machine of a person's own that nobody vouches for is opened once they compared what it shows
// of itself, and not where they said no.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_of_ones_own_is_opened_once_its_certificate_was_compared() {
    if there_is_none() {
        return;
    }
    let is_another = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let Some((at, digest)) = a_box_of_their_own(Arc::clone(&is_another)).await else {
        return;
    };
    for (answer, shows) in [
        (ApprovalResolution::AllowedOnce, "\"Box\""),
        (ApprovalResolution::Denied, "denied"),
    ] {
        let lab = Arc::new(Lab::new(
            &[
                steps(json!([{ "do": "navigate", "url": format!("https://{at}/") }])),
                say("been there"),
                steps(json!([{ "do": "navigate", "url": format!("https://{at}/again") }])),
                say("been there again"),
            ],
            None,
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
        let questions = lab.questions(session);
        assert!(questions[0].0.contains("(network.lan)"), "{questions:?}");
        assert!(
            questions[1].0.contains(&digest) && questions[1].0.contains("(browser.trust)"),
            "{digest}: {questions:?}"
        );
        let told = lab.told(session, "browser");
        assert!(told[0].1.contains(shows), "{}", told[0].1);
        assert!(!told[0].1.contains("tell is not"), "{}", told[0].1);
        // What was said yes to is that certificate, and nobody else is that machine.
        if answer == ApprovalResolution::AllowedOnce {
            is_another.store(true, std::sync::atomic::Ordering::SeqCst);
            lab.turn(session).await;
            let told = lab.told(session, "browser");
            assert!(!told[1].1.contains(shows), "{}", told[1].1);
            assert_eq!(lab.questions(session).len(), 2, "nor is it asked about");
            is_another.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

// What a task read since does not go where its own pages were let send without being asked about;
// and a step that only moves the pointer tells a page of the web something, whichever tab it was
// gone to by.
#[tokio::test(flavor = "multi_thread")]
async fn with_private_data_read_nothing_is_told_by_a_way_that_was_let_before() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let picture = json!({ "do": "left_click", "element": "button \"Picture\"" });
    let lab = Arc::new(Lab::new(
        &[
            serve(),
            steps(json!([{ "do": "navigate", "url": "localhost:8123" }, picture])),
            steps(json!([{ "do": "navigate", "url": "http://shop.example/" }])),
            say("ready"),
            steps(json!([{ "do": "switch_tab", "tab": "tab-1" }, picture])),
            steps(json!([
                { "do": "switch_tab", "tab": "web-1" },
                { "do": "mouse_move", "x": 5, "y": 5 }
            ])),
            say("done"),
        ],
        Some(&web),
        BrowserSettings::default(),
    ));
    let session = lab.session().await;
    let turn = {
        let lab = Arc::clone(&lab);
        tokio::spawn(async move { lab.turn(session).await })
    };
    lab.person(session, ApprovalResolution::AllowedOnce)
        .await
        .unwrap();
    assert_eq!(turn.await.unwrap(), LoopOutcome::Waiting);
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(lab.questions(session).len(), 2);
    lab.taint(session);
    let turn = {
        let lab = Arc::clone(&lab);
        tokio::spawn(async move { lab.turn(session).await })
    };
    for _ in 0..2 {
        lab.person(session, ApprovalResolution::Denied)
            .await
            .unwrap();
    }
    turn.await.unwrap();
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 4, "{questions:?}");
    assert!(
        questions[2].0.contains("would ask cdn.example"),
        "{questions:?}"
    );
    assert!(questions[3].0.contains("shop.example"), "{questions:?}");
    let pictures = web.asked();
    let pictures = pictures.iter().filter(|line| line.contains("cdn.example"));
    assert_eq!(pictures.count(), 1);
}

// A machine of its person's own network is sent things by its own pages alone: a page that is only
// read takes nobody there, a frame of its own is its own; and a page of the web that the agent's own
// page leads to asks this computer for nothing, from an empty frame of its either.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_of_the_web_does_nothing_to_a_machine_or_to_this_computer() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Arc::new(Lab::new(
        &[
            steps(json!([
                { "do": "navigate", "url": "http://nas.local/" },
                { "do": "expect", "text": "the disks are well" },
            ])),
            steps(json!([
                { "do": "new_tab", "url": "http://evil.example/" },
                { "do": "wait", "seconds": 2 },
            ])),
            serve(),
            steps(json!([
                { "do": "navigate", "url": "localhost:8123" },
                { "do": "left_click", "element": "link \"Pay\"" },
                { "do": "wait", "seconds": 2 },
            ])),
            say("been round"),
        ],
        Some(&web),
        BrowserSettings::default(),
    ));
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    lab.answer(session, ApprovalResolution::AllowedOnce);
    let goes_on = async || {
        lab.runtime
            .resume(session, Cancellation::new())
            .await
            .unwrap()
            .outcome
    };
    assert_eq!(goes_on().await, LoopOutcome::Waiting);
    lab.answer(session, ApprovalResolution::AllowedOnce);
    let person = lab.person(session, ApprovalResolution::AllowedOnce);
    assert_eq!(goes_on().await, LoopOutcome::TurnComplete);
    person.await.unwrap();
    let told = lab.told(session, "browser");
    assert!(told[0].1.contains("expect: it holds"), "{}", told[0].1);
    assert!(
        told[1]
            .1
            .contains("nas.local is a machine of your person's own network"),
        "{}",
        told[1].1
    );
    assert!(
        told[2]
            .1
            .contains("no page of the web is let ask this computer"),
        "{}",
        told[2].1
    );
    let asked = web.asked();
    assert!(!asked.iter().any(|line| line.contains("POST")), "{asked:?}");
}

// A machine of its person's own network is in a browser of its own, beside the one for the web, each
// gone back to by its tab's name; and an empty tab of either is made another device with nobody asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_of_its_persons_is_in_a_browser_of_its_own() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            steps(json!([{ "do": "navigate", "url": "http://nas.local/" }])),
            steps(json!([
                { "do": "navigate", "url": "http://shop.example/" },
                { "do": "new_tab" },
                { "do": "emulate", "device": { "width": 400, "height": 700 } },
                { "do": "list_tabs" },
                { "do": "switch_tab", "tab": "net-1" },
                { "do": "expect", "text": "the disks are well" },
            ])),
            say("both are there"),
        ],
        Some(&web),
        BrowserSettings::default(),
    );
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    for ends in [LoopOutcome::Waiting, LoopOutcome::TurnComplete] {
        lab.answer(session, ApprovalResolution::AllowedOnce);
        let went = lab.runtime.resume(session, Cancellation::new()).await;
        assert_eq!(went.unwrap().outcome, ends);
    }
    let told = lab.told(session, "browser");
    assert!(!told[0].1.contains("not done"), "{}", told[0].1);
    let told = &told[1].1;
    for there in ["web-2", "net-1", "expect: it holds"] {
        assert!(told.contains(there), "{there}: {told}");
    }
    assert!(!told.contains("not done"), "{told}");
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 2, "{questions:?}");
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
note = came.steps[1].found[0]
done = await browser.run([{"do": "type", "ref": note.ref, "text": "milk"}, {"do": "read_page"}])
link = next(e for e in done.steps[1].found if e.role == "link")
print(note.role, [e.value for e in done.steps[1].found if e.ref == note.ref], link.address)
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
    assert!(
        told[0].1.contains("textbox ['milk'] http://shop.example/"),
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

// Signed in as its person at a site they signed in to for it, an agent is asked about once for the
// session; what its page would send there is put to them first, saying what it holds; what it read
// there is theirs, and what the site gave them meanwhile is kept.
#[tokio::test(flavor = "multi_thread")]
async fn as_its_person_an_agent_reads_at_their_word_and_sends_nothing_unasked() {
    if there_is_none() {
        return;
    }
    for (answer, shows, sent) in [
        (ApprovalResolution::AllowedOnce, "2 expect: it holds", 1),
        (ApprovalResolution::Denied, "the person asked denied it", 0),
    ] {
        let web = shop();
        let lab = Arc::new(Lab::new(
            &[
                as_ada(json!([
                    { "do": "navigate", "url": "http://club.example/" },
                    { "do": "find", "query": "Post" },
                    { "do": "screenshot" },
                ])),
                as_ada(json!([
                    { "do": "left_click", "ref": "ref_1" },
                    { "do": "expect", "text": "posted" },
                ])),
                say("said hello"),
            ],
            Some(&web),
            BrowserSettings::default(),
        ));
        lab.signs_in();
        let session = lab.session().await;
        assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
        assert_eq!(web.asked(), Vec::<String>::new());
        let asked = &lab.questions(session)[0].0;
        assert!(
            asked.starts_with(
                "its browser would open club.example and what is below that name signed in as \
                 you, and go nowhere else (browser.signed_in)"
            ) && asked.contains("goes to its model"),
            "{asked}"
        );
        lab.answer(session, ApprovalResolution::AllowedSession);
        let person = lab.person(session, answer);
        lab.runtime
            .resume(session, Cancellation::new())
            .await
            .unwrap();
        person.await.unwrap();

        let told = lab.told(session, "browser");
        assert!(told[0].1.contains("button \"Post\""), "{}", told[0].1);
        assert!(told[1].1.contains(shows), "{}", told[1].1);
        let questions = lab.questions(session);
        assert_eq!(questions.len(), 2, "{questions:?}");
        assert_eq!(
            questions[1].0,
            "the page at http://club.example/, signed in to club.example as you, on which it was \
             told to left_click button \"Post\", would POST http://club.example/posts (words \
             \"hi\"; 8 bytes): to club.example and what is below that name (browser.send)"
        );
        let posts = web.asked().iter().filter(|a| a.contains("POST")).count();
        assert_eq!(posts, sent);
        let sends = lab.told(session, "browser.send");
        assert_eq!(sends.len(), 1, "a change is a call of its own");
        assert_eq!(sends[0].0 == OperationStatus::Completed, sent == 1);

        // It is theirs: the task holds their data, and what is kept of its pages is classed so.
        assert!(
            questions[0]
                .0
                .contains("pictures and files it takes there too"),
            "{}",
            questions[0].0
        );
        let sources: Vec<_> = lab
            .events(session)
            .into_iter()
            .filter_map(|event| match event {
                DomainEvent::TaskTainted(tainted) => Some(tainted.source),
                _ => None,
            })
            .collect();
        assert_eq!(
            sources,
            [oath_core::task::TaintSource::Site("club.example".into())]
        );
        // The yes that lets its model read there lets it look too.
        let kept: Vec<(String, bool)> = lab
            .db
            .reader()
            .unwrap()
            .prepare(
                "SELECT sensitivity, shown_by_yes FROM artifacts WHERE mime_type = 'image/png'",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(!kept.is_empty());
        assert!(
            kept.iter()
                .all(|(class, shown)| class == "SENSITIVE" && *shown),
            "{kept:?}"
        );
        let run = &lab.runs(session)[0];
        assert_eq!(run.site.as_deref(), Some("club.example"));
        let renewed = lab.sites.get("club.example").unwrap().unwrap();
        assert!(renewed.renewed_at.is_some(), "{renewed:?}");
    }
}

// A machine of its person's own network is gone to as them where it was as they signed in, and at
// another port the list names; what they signed in through on the web is not beside it, nor a machine
// beside a site of the web.
#[tokio::test(flavor = "multi_thread")]
async fn signed_in_a_machine_is_where_it_was_and_apart_from_the_web() {
    if there_is_none() {
        return;
    }
    for (site, with, machines) in [
        ("nas.local", "club.example", &["nas.local:5001"][..]),
        ("club.example", "nas.local", &["nas.local:80"][..]),
    ] {
        let web = shop();
        let there = json!([
            { "do": "navigate", "url": format!("http://{site}/") },
            { "do": "get_page_text" },
        ]);
        let lab = Lab::new(
            &[there_as(site, &there), say("been there")],
            Some(&web),
            BrowserSettings::default(),
        );
        lab.signs_in_to(site, &[with], machines);
        let session = lab.session().await;
        assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
        lab.answer(session, ApprovalResolution::AllowedSession);
        let went = lab.runtime.resume(session, Cancellation::new()).await;
        assert_eq!(went.unwrap().outcome, LoopOutcome::TurnComplete);
        let told = &lab.told(session, "browser")[0].1;
        assert!(!told.contains("not done"), "{site}: {told}");
        assert!(
            web.asked().iter().any(|line| line.starts_with(site)),
            "{site}"
        );
    }
}

// Theirs by their own hand, a machine stays reached however often they take it over, and they go from
// it to no site of the web in the same browser.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_taken_over_twice_is_reached_still_and_leads_to_no_site() {
    use oath_browser::work::ByHand;
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            steps(json!([{ "do": "navigate", "url": "http://nas.local/" }])),
            say("it wants a sign-in"),
            there_as(
                "nas.local",
                &json!([
                    { "do": "navigate", "url": "http://nas.local/again" },
                    { "do": "expect", "text": "the disks are well" },
                ]),
            ),
            say("it is well"),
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
    let browsers = lab.runtime.browsers().unwrap();
    let id = browsers.at_work(Some(session)).await[0].id;
    for hand in [
        ByHand::Words("ada".into()),
        ByHand::Go("http://evil.example/".into()),
    ] {
        browsers.take_over(LOCAL_USER, id).await.unwrap();
        browsers.by_hand(LOCAL_USER, id, &[hand]).await.unwrap();
        for _ in 0..10 {
            let look = browsers.look(LOCAL_USER, id, 0, Duration::from_millis(100));
            look.await.unwrap();
        }
        let given = browsers.give_back(LOCAL_USER, id, None).await.unwrap();
        assert_eq!(given.as_them_at.as_deref(), Some("nas.local"));
    }
    assert!(
        !web.asked()
            .iter()
            .any(|line| line.starts_with("evil.example"))
    );
    lab.turn(session).await;
    let told = lab.told(session, "browser");
    assert!(told[1].1.contains("expect: it holds"), "{}", told[1].1);
    let again = |line: &String| line.starts_with("nas.local GET /again");
    assert!(web.asked().iter().any(again), "{:?}", web.asked());
}

// It goes nowhere but where its person is signed in, one browser at a time is there as them, and
// once they sign out none is.
#[tokio::test(flavor = "multi_thread")]
async fn as_its_person_an_agent_goes_nowhere_else_and_no_other_is_there_too() {
    if there_is_none() {
        return;
    }
    let web = shop();
    let there = || as_ada(json!([{ "do": "navigate", "url": "http://club.example/" }]));
    let lab = Lab::new(
        &[
            as_ada(json!([{ "do": "navigate", "url": "http://shop.example/" }])),
            there(),
            say("been there"),
            there(),
            say("another was there"),
            there(),
            say("no more"),
        ],
        Some(&web),
        BrowserSettings::default(),
    );
    lab.signs_in();
    let session = lab.session().await;
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    lab.answer(session, ApprovalResolution::AllowedSession);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();
    let told = lab.told(session, "browser");
    assert!(
        told[0].1.contains("goes to club.example alone"),
        "{}",
        told[0].1
    );
    assert_eq!(web.asked(), ["club.example GET / HTTP/1.1"]);

    let other = lab.session().await;
    assert_eq!(lab.turn(other).await, LoopOutcome::Waiting);
    lab.answer(other, ApprovalResolution::AllowedSession);
    lab.runtime
        .resume(other, Cancellation::new())
        .await
        .unwrap();
    let told = lab.told(other, "browser");
    assert!(
        told[0].1.contains("is at club.example as its person"),
        "{}",
        told[0].1
    );

    lab.sites.sign_out("club.example").unwrap();
    lab.turn(session).await;
    let told = lab.told(session, "browser");
    assert!(
        told.last()
            .unwrap()
            .1
            .contains("is not signed in to club.example"),
        "{told:?}"
    );
    assert_eq!(web.asked().len(), 1);
}

// Its person sees the browser an agent has, takes it over, and types there. The agent waits before
// its next step until they give it back; then it goes on there as them, with nobody asked about
// being let in, but each change is put to them. The next page of the web is another browser's.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_takes_the_browser_over_and_its_agent_goes_on_there_as_them() {
    use oath_browser::work::ByHand;
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Arc::new(Lab::new(
        &[
            steps(json!([{ "do": "navigate", "url": "http://club.example/" }])),
            say("it wants a sign-in"),
            steps(json!([{ "do": "find", "query": "Post" }])),
            as_ada(json!([{ "do": "find", "query": "Post" }])),
            as_ada(json!([
                { "do": "left_click", "ref": "ref_2" },
                { "do": "expect", "text": "posted" },
            ])),
            say("posted"),
            as_ada(json!([{ "do": "find", "query": "Post" }])),
            say("no more"),
        ],
        Some(&web),
        BrowserSettings::default(),
    ));
    let session = lab.session().await;
    lab.turn(session).await;
    lab.answer(session, ApprovalResolution::AllowedOnce);
    lab.runtime
        .resume(session, Cancellation::new())
        .await
        .unwrap();

    let browsers = lab.runtime.browsers().unwrap();
    let there = browsers.at_work(Some(session)).await;
    assert_eq!(there.len(), 1, "{there:?}");
    let id = there[0].id;
    assert!(there[0].taken_by.is_none() && there[0].site.is_none());
    let look = browsers
        .look(LOCAL_USER, id, 0, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(look.seen.picture.is_some());
    let words = [ByHand::Words("ada".into())];
    assert!(browsers.by_hand(LOCAL_USER, id, &words).await.is_err());
    browsers.take_over(LOCAL_USER, id).await.unwrap();
    let another = oath_core::ids::PrincipalId::generate();
    assert!(browsers.take_over(another, id).await.is_err());
    assert!(browsers.by_hand(another, id, &words).await.is_err());
    browsers.by_hand(LOCAL_USER, id, &words).await.unwrap();

    // Its agent's next list waits for them.
    let turn = {
        let lab = Arc::clone(&lab);
        tokio::spawn(async move { lab.turn(session).await })
    };
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(!turn.is_finished());
    assert_eq!(lab.told(session, "browser").len(), 1, "it waits");
    let person = lab.person(session, ApprovalResolution::AllowedOnce);
    let given = browsers.give_back(LOCAL_USER, id, None).await.unwrap();
    assert_eq!(given.as_them_at.as_deref(), Some("club.example"));
    assert_eq!(turn.await.unwrap(), LoopOutcome::TurnComplete);
    person.await.unwrap();

    let told = lab.told(session, "browser");
    assert!(
        told[1]
            .1
            .contains("was at club.example as themselves and has given it back")
            && told[1].1.contains("`signed_in` \"club.example\""),
        "{}",
        told[1].1
    );
    assert!(told[2].1.contains("button \"Post\""), "{}", told[2].1);
    assert!(told[3].1.contains("2 expect: it holds"), "{}", told[3].1);
    let questions = lab.questions(session);
    assert_eq!(questions.len(), 2, "{questions:?}");
    assert!(
        questions[1].0.contains("(browser.send)"),
        "{}",
        questions[1].0
    );
    let there = browsers.at_work(Some(session)).await;
    assert_eq!(there[0].site.as_deref(), Some("club.example"));
    let hands: Vec<(bool, bool)> = lab
        .events(session)
        .into_iter()
        .filter_map(|event| match event {
            DomainEvent::BrowserTakenOver(hands) => Some((hands.taken, hands.typed)),
            _ => None,
        })
        .collect();
    assert_eq!(hands, [(true, false), (false, true)]);

    // Ended by them, it is gone, and nobody has it.
    browsers.end_one(id).await.unwrap();
    assert!(browsers.at_work(None).await.is_empty());
    assert!(browsers.take_over(LOCAL_USER, id).await.is_err());

    // And what they were signed in to there with it: that was let for that browser.
    lab.turn(session).await;
    let told = lab.told(session, "browser");
    assert!(
        told.last()
            .unwrap()
            .1
            .contains("is not signed in to club.example"),
        "{told:?}"
    );
}

// An agent that read what its person marked private is let be at a site as them only at their word,
// though they gave it that themselves.
#[tokio::test(flavor = "multi_thread")]
async fn with_private_data_read_a_site_its_person_was_at_is_asked_about() {
    use oath_browser::work::ByHand;
    if there_is_none() {
        return;
    }
    let web = shop();
    let lab = Lab::new(
        &[
            steps(json!([{ "do": "navigate", "url": "http://club.example/" }])),
            say("it wants a sign-in"),
            as_ada(json!([{ "do": "left_click", "element": "button \"Post\"" }])),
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
    let browsers = lab.runtime.browsers().unwrap();
    let id = browsers.at_work(Some(session)).await[0].id;
    browsers.take_over(LOCAL_USER, id).await.unwrap();
    let words = [ByHand::Words("ada".into())];
    browsers.by_hand(LOCAL_USER, id, &words).await.unwrap();
    browsers.give_back(LOCAL_USER, id, None).await.unwrap();
    lab.taint(session);
    assert_eq!(lab.turn(session).await, LoopOutcome::Waiting);
    let questions = lab.questions(session);
    assert!(
        questions[1].0.contains("signed in as you") && questions[1].0.contains("Post"),
        "{questions:?}"
    );
}

// Whoever signed in with nothing typed, by a telephone, is asked whether they did before their
// agent has the browser again; it goes on there as them where they did and as nobody where not.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_a_site_knows_anew_is_asked_whether_that_is_theirs() {
    if there_is_none() {
        return;
    }
    for (theirs, as_them_at) in [(true, Some("phone.example")), (false, None)] {
        let web = shop();
        let lab = Lab::new(
            &[
                steps(json!([{ "do": "navigate", "url": "http://phone.example/" }])),
                say("it wants a telephone"),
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
        let browsers = lab.runtime.browsers().unwrap();
        let id = browsers.at_work(Some(session)).await[0].id;
        browsers.take_over(LOCAL_USER, id).await.unwrap();
        let again = [oath_browser::work::ByHand::Again];
        browsers.by_hand(LOCAL_USER, id, &again).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        let given = browsers.give_back(LOCAL_USER, id, None).await.unwrap();
        assert_eq!(given.asks_about.as_deref(), Some("phone.example"));
        assert!(browsers.at_work(Some(session)).await[0].taken_by.is_some());
        let given = browsers
            .give_back(LOCAL_USER, id, Some(theirs))
            .await
            .unwrap();
        assert_eq!(given.as_them_at.as_deref(), as_them_at);
        assert!(given.asks_about.is_none());
    }
}

// The profile a window somebody signed in in was killed with holds what they are signed in by: the
// next host removes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_a_killed_sign_in_left_is_removed() {
    let lab = Lab::new(&[say("hello")], None, BrowserSettings::default());
    assert!(lab.dir.path().join(LEFT).parent().unwrap().exists());
    assert!(!lab.dir.path().join(LEFT).exists());
}

//! A browser its person has installed, in a sandbox of oath's.
//!
//! It keeps its own sandbox inside the host's, is spoken to by its pipe alone, reaches what its
//! gateway lets it and nothing else, and sees nothing of the person's. The cases that launch need
//! a Chromium or one made from it, and pass over a host with none, saying so: a browser is its
//! person's to install, and oath works without.

use std::time::Duration;

use oath_browser::keeps::Keeps;
use oath_browser::keys::Held;
use oath_browser::reading::Meaning;
use oath_browser::state::{NoFile, Project, Whose};
use oath_browser::wire::{Event, Wire};
use oath_browser::work::{
    Button, ByHand, Change, Done, Felt, FileMade, Kind, Pointer, Said, Seen, Stopped,
};
use oath_core::sandbox::BrowserPages;
use oath_execution::browser::Browser;
use oath_execution::browser::files::Files;
use oath_execution::capability::process::{ExecRequest, ProcessCapability as _, ProcessElevation};
use oath_execution::egress::Loads;
use oath_execution::protected::Protection;
use oath_execution::sandbox::WorkspaceAccess;
use oath_execution::sandbox::shared::Shared;
use oath_execution::supervisor::{Elevated, Launch};
use oath_execution::{ProcessSupervisor, Unjournaled};
use serde_json::{Value, json};

use crate::egress_gateway::{Lab, SERVED};

mod apart;
mod leaves;
mod reviewed;

/// The browser here, if there is one: the one `OATH_TEST_BROWSER` says where it is, or the first
/// found.
#[allow(clippy::print_stderr)]
fn browser() -> Option<Browser> {
    let named = std::env::var_os("OATH_TEST_BROWSER")
        .map(std::path::PathBuf::from)
        .filter(|at| at.is_absolute());
    match Browser::find(named.as_deref()) {
        Ok(browser) => Some(browser),
        Err(why) => {
            assert!(
                std::env::var_os("OATH_TEST_BROWSER").is_none(),
                "a browser is asked for here: {why}"
            );
            eprintln!("passed over: {why}");
            None
        }
    }
}

struct Running {
    wire: Wire,
    channel: oath_execution::background::Channelled,
    _files: Files,
}

/// The folder a browser of `lab`'s and its host pass files by.
fn folder(lab: &Lab) -> Files {
    static MADE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let made = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let beside = lab.workspace().parent().unwrap();
    Files::at(beside.join(format!("files-{made}"))).unwrap()
}

/// Something that knows one thing: that whoever wants to throw a thing away means to close it.
#[derive(Debug)]
struct Throwing;

impl Meaning for Throwing {
    fn near(
        &self,
        query: String,
        these: Vec<String>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<f32>>> + Send>> {
        Box::pin(async move {
            (query == "dismiss it").then(|| {
                these
                    .iter()
                    .map(|one| {
                        if one.starts_with("button Close") {
                            0.9
                        } else {
                            0.2
                        }
                    })
                    .collect()
            })
        })
    }
}

/// The agent's project, as its own pages are given it: a page, what it asks for, and a file that
/// is not for one.
#[derive(Debug)]
struct Pages;

impl Project for Pages {
    fn file(
        &self,
        path: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<u8>, NoFile>> + Send>> {
        Box::pin(async move {
            match path.as_str() {
                "docs/index.html" => Ok(b"<!doctype html><title>Docs</title><p id=p></p>\
                    <script type=module src=js/say.js></script>"
                    .to_vec()),
                "docs/js/say.js" => Ok(b"const env = await fetch('/.env'); \
                    p.textContent = 'from the project, ' + env.status"
                    .to_vec()),
                ".env" => Err(NoFile::Kept("it may hold a secret".into())),
                _ => Err(NoFile::None),
            }
        })
    }
}

/// What a change holds, each field with what it says where that is told.
fn held(change: &Change) -> Vec<String> {
    let of = |field: &oath_browser::sent::Field| match &field.says {
        Some(says) => format!("{}={says}", field.name),
        None => field.name.clone(),
    };
    change.fields.iter().map(of).collect()
}

/// `bytes`, which are a `kind`, as a server reads one.
fn pem(kind: &str, bytes: &[u8]) -> String {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD.encode(bytes);
    let lines: Vec<&str> = (bytes.as_bytes().chunks(64))
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        lines.join("\n")
    )
}

/// The pages the tests work, each at its name.
const PAGES: &str = include_str!("fixtures/browser_pages.py");

/// A browser on its agent's own pages, which a command of the agent serves, worked by the steps a
/// test gives it.
struct Worked {
    browser: oath_browser::work::Browser,
    files: std::sync::Arc<Files>,
    channel: oath_execution::background::Channelled,
}

impl Worked {
    /// Do each step, and give what each told or why it was not done.
    async fn steps(&self, steps: &[Value]) -> Vec<Result<Done, Stopped>> {
        let mut told = Vec::new();
        for step in oath_browser::step::read(steps).unwrap() {
            let mut came = self.browser.step(&step).await;
            // Nobody is asked anything here: where a page may not go it does not.
            loop {
                came = match &came {
                    Err(Stopped::Leads(to)) => {
                        let no = Err(format!("nobody said yes to {}", to.host));
                        self.browser.go_on(to, no).await
                    }
                    Err(Stopped::Reaches(hosts)) => {
                        let no = Err(format!("nobody said yes to {}", hosts.join(", ")));
                        self.browser.reach(no).await
                    }
                    _ => break,
                };
            }
            told.push(came);
        }
        told
    }

    /// Do one, which must be done, and give what it told.
    async fn told(&self, step: Value) -> String {
        match self.steps(std::slice::from_ref(&step)).await.remove(0) {
            Ok(done) => done.told,
            Err(why) => panic!(
                "{step}: {why:?}\n{}",
                self.channel.control.stderr_tail(4_000)
            ),
        }
    }

    /// Do one, which must not be, and give why.
    async fn refused(&self, step: Value) -> String {
        match self.steps(std::slice::from_ref(&step)).await.remove(0) {
            Err(Stopped::Said(why)) => why,
            other => panic!("{step}: {other:?}"),
        }
    }

    /// Do one that makes a file, and give it.
    async fn kept(&self, step: Value) -> FileMade {
        match self.steps(std::slice::from_ref(&step)).await.remove(0) {
            Ok(Done {
                file: Some(file), ..
            }) => file,
            other => panic!("{step}: {other:?}"),
        }
    }

    /// Do each until a page would send something by itself, and give that. How long a step takes is
    /// the machine's, so it may come in any of them.
    async fn sends_by_itself(&self, steps: &[Value]) -> Vec<Change> {
        for step in steps {
            match self.steps(std::slice::from_ref(step)).await.remove(0) {
                Ok(_) => {}
                Err(Stopped::Sends(changes)) => return changes,
                other => panic!("{step}: {other:?}"),
            }
        }
        let news = self.browser.news().join("\n");
        panic!("it sends something: {news}\n{}", self.sent().await);
    }

    /// Go `to` from a page that sends something as it begins to be left, and give what is asked about.
    /// A browser at work on much else may say that a page goes before it says what that sends: that is
    /// then not sent, and is told of, and it is gone from again.
    async fn sends_as_it_goes(&self, to: &str) -> Vec<Change> {
        for _ in 0..5 {
            self.opens("chain").await;
            self.told(json!({ "do": "left_click", "element": "button \"Sends at the end\"" }))
                .await;
            let goes = json!({ "do": "navigate", "url": to });
            match self.steps(&[goes]).await.remove(0) {
                Err(Stopped::Sends(changes)) => return changes,
                Ok(_) => {}
                other => panic!("{other:?}"),
            }
            let news = self.browser.news().join("\n");
            assert!(
                news.contains("/order-at-beforeunload as it was left, and it was not"),
                "{news}"
            );
        }
        panic!("it is never said in time");
    }

    /// Press what `name` finds, and give what its page would send of it.
    async fn would_send(&self, name: &str) -> Vec<Change> {
        let reference = self.found(name).await;
        let step = json!({ "do": "left_click", "ref": reference });
        match self.steps(std::slice::from_ref(&step)).await.remove(0) {
            Err(Stopped::Sends(changes)) => changes,
            other => panic!("{name}: {other:?}"),
        }
    }

    /// Do one thing by a person's hand, and give what came of it.
    async fn hand(&self, what: ByHand) -> Felt {
        self.browser
            .by_hand(&what)
            .await
            .unwrap_or_else(|why| panic!("{what:?}: {why:?}"))
    }

    /// Press what is at `at` by hand.
    async fn pressed(&self, at: (f64, f64)) -> Felt {
        let pointer = |does| ByHand::Pointer {
            does,
            at,
            presses: 1,
            held: Held::default(),
        };
        self.hand(pointer(Pointer::Down(Button::Left))).await;
        self.hand(pointer(Pointer::Up(Button::Left))).await
    }

    /// Look until `shows` is so of what is seen.
    async fn seen(&self, after: u64, shows: impl Fn(&Seen) -> bool) -> Seen {
        let mut last = None;
        for _ in 0..50 {
            let seen = self
                .browser
                .look(after, Duration::from_millis(200))
                .await
                .unwrap();
            if shows(&seen) {
                return seen;
            }
            last = Some(Seen {
                picture: seen.picture.map(|_| "one".to_owned()),
                ..seen
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("it was not seen: {last:?}");
    }

    /// What was sent to the server its pages are at, that is no reading.
    async fn sent(&self) -> String {
        self.told(json!({ "do": "navigate", "url": "localhost:8130/seen" }))
            .await;
        let told = self.told(json!({ "do": "get_page_text" })).await;
        let (_, sent) = told
            .split_once("sent: ")
            .unwrap_or_else(|| panic!("{told}"));
        // What a page sends at one time comes in any order.
        let mut sent: Vec<&str> = sent.split_whitespace().collect();
        sent.sort_unstable();
        sent.join(" ")
    }

    /// The reference of what `find` finds first for `query`.
    async fn found(&self, query: &str) -> String {
        let told = self.told(json!({ "do": "find", "query": query })).await;
        let first = told.lines().next().unwrap_or_default();
        let (_, rest) = first
            .split_once("[ref_")
            .unwrap_or_else(|| panic!("{query}: {told}"));
        format!("ref_{}", rest.split(']').next().unwrap())
    }
}

/// Work a browser on the pages a command of its agent serves, by `work`; none where no browser is
/// here.
fn on_its_own_pages<F>(work: impl FnOnce(Worked) -> F)
where
    F: std::future::Future<Output = ()>,
{
    on_pages_of(Whose::Own, work);
}

/// The same, the pages being taken for `whose` they are said to be.
fn on_pages_of<F>(whose: Whose, work: impl FnOnce(Worked) -> F)
where
    F: std::future::Future<Output = ()>,
{
    on_pages_in(&Lab::new(), whose, |page, _| work(page));
}

/// The same as its own, with `pages` on the web and on a machine of its person's, `work` being given
/// the gateway that lets it reach them.
fn on_its_own_and<F>(
    pages: apart::Web,
    work: impl FnOnce(Worked, oath_execution::egress::Told) -> F,
) where
    F: std::future::Future<Output = ()>,
{
    let (at, _asked) = apart::serves(pages);
    on_pages_in(&Lab::of_the_web(apart::NAMES, at), Whose::Own, work);
}

fn on_pages_in<F>(
    lab: &Lab,
    whose: Whose,
    work: impl FnOnce(Worked, oath_execution::egress::Told) -> F,
) where
    F: std::future::Future<Output = ()>,
{
    let Some(browser) = browser() else { return };
    let supervisor = lab.supervisor(true);
    let process = lab.process(false);
    block_on(async {
        let shared = shared_in(lab).await;
        let files = std::sync::Arc::new(folder(lab));
        let running = start_channel(
            lab,
            &supervisor,
            &browser,
            BrowserPages::Own,
            Some(shared.clone()),
            Loads::Nothing,
            &files,
        )
        .await;
        let its_own = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let pem = pem("CERTIFICATE", its_own.cert.der())
            + &pem("PRIVATE KEY", &its_own.signing_key.serialize_der());
        let script = PAGES.replace("THE CERTIFICATE", &pem);
        std::fs::write(lab.workspace().join("served.py"), script).unwrap();
        let mut request = served("");
        request.argv = ["/usr/bin/python3", "served.py"]
            .map(str::to_owned)
            .to_vec();
        let process = process.sharing(shared);
        let context = lab.context(lab.operation("exec"));
        let serving = async {
            let allowed = process
                .authorize_exec(&context, &request.elevation)
                .unwrap();
            process
                .exec_authorized(allowed, &request, None, &mut Unjournaled)
                .await
                .unwrap()
        };
        let working = async {
            let mut channel = running;
            let gateway = channel.gateway.clone().unwrap();
            let (stdin, stdout) = pipes(&mut channel);
            let browser = oath_browser::work::Browser::open(
                stdout,
                stdin,
                Some(whose),
                &oath_execution::browser::files::Files::downloads(),
                Some(std::sync::Arc::new(Pages)),
            )
            .await
            .unwrap_or_else(|why| panic!("{why}\n{}", channel.control.stderr_tail(4_000)))
            .with_meaning(Some(std::sync::Arc::new(Throwing)));
            browser.allow("localhost");
            // The server may still be starting.
            let open = json!({ "do": "navigate", "url": "localhost:8130/form" });
            let worked = Worked {
                browser,
                files,
                channel,
            };
            for _ in 0..100 {
                if worked.steps(std::slice::from_ref(&open)).await[0].is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            work(worked, gateway).await;
        };
        tokio::select! {
            ended = serving => panic!("{ended:?}"),
            () = working => {}
        }
    });
}

fn served(script: &str) -> ExecRequest {
    ExecRequest {
        argv: ["/usr/bin/python3", "-c", script]
            .map(str::to_owned)
            .to_vec(),
        cwd: None,
        timeout_ms: Some(120_000),
        reads_only: false,
        elevation: ProcessElevation::default(),
        wait_seconds: None,
    }
}

/// Start `browser` for `pages`, on `shared`'s loopback where it has one, and speak to it.
async fn start(
    lab: &Lab,
    supervisor: &ProcessSupervisor,
    browser: &Browser,
    pages: BrowserPages,
    shared: Option<Shared>,
    loads: Loads,
) -> Running {
    let files = folder(lab);
    let mut channel = start_channel(lab, supervisor, browser, pages, shared, loads, &files).await;
    let (stdin, stdout) = pipes(&mut channel);
    let wire = Wire::open(stdout, stdin, |_, _: Event| {});
    Running {
        wire,
        channel,
        _files: files,
    }
}

async fn start_channel(
    lab: &Lab,
    supervisor: &ProcessSupervisor,
    browser: &Browser,
    pages: BrowserPages,
    shared: Option<Shared>,
    loads: Loads,
    files: &Files,
) -> oath_execution::background::Channelled {
    let context = lab.context(lab.operation("browser"));
    supervisor
        .start_extension(Launch {
            context: &context,
            access: WorkspaceAccess::Hidden,
            workspace_root: lab.workspace(),
            cwd: oath_execution::sandbox::HOME_TARGET.to_owned(),
            command: browser.command(pages),
            timeout: Duration::MAX,
            cancel: None,
            python_runtime: None,
            extensions: browser.mounts(),
            dispatch: None,
            protection: Protection::fixed(),
            elevated: Elevated {
                browser: Some(pages),
                loads,
                shared,
                files: Some(files.path().to_owned()),
                ..Elevated::none()
            },
        })
        .await
        .unwrap()
}

/// The two ends of its pipe.
fn pipes(
    channel: &mut oath_execution::background::Channelled,
) -> (tokio::process::ChildStdin, tokio::process::ChildStdout) {
    let mut idle = tokio::process::Command::new("/bin/true")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    (
        std::mem::replace(&mut channel.stdin, idle.stdin.take().unwrap()),
        std::mem::replace(&mut channel.stdout, idle.stdout.take().unwrap()),
    )
}

impl Running {
    async fn call(&self, session: Option<&str>, method: &str, params: Value) -> Value {
        match self.wire.call(session, method, params).await {
            Ok(result) => result,
            Err(fault) => panic!("{fault}\n{}", self.channel.control.stderr_tail(4_000)),
        }
    }

    /// Open `url` and say what its page then shows, or what stood in its way.
    async fn opened(&self, url: &str) -> (String, Option<String>) {
        let target = self
            .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await;
        let attached = self
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target["targetId"], "flatten": true }),
            )
            .await;
        let session = attached["sessionId"].as_str().unwrap().to_owned();
        let session = Some(session.as_str());
        self.call(session, "Page.enable", json!({})).await;
        let went = self
            .call(session, "Page.navigate", json!({ "url": url }))
            .await;
        // Its page there and done with what it runs as it loads.
        let mut shown = String::new();
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let said = self
                .call(
                    session,
                    "Runtime.evaluate",
                    json!({ "expression": "document.readyState + '|' + document.body.innerText",
                            "returnByValue": true }),
                )
                .await;
            let said = said["result"]["value"].as_str().unwrap_or_default();
            if let Some(text) = said.strip_prefix("complete|") {
                shown = text.to_owned();
                if !text.is_empty() {
                    break;
                }
            }
        }
        (shown, went["errorText"].as_str().map(str::to_owned))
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

// Its own sandbox stands inside the host's, which says so itself; it sees no folder of its
// person's; and it goes when it is told to.
#[cfg(target_os = "linux")]
#[test]
fn a_browser_keeps_its_own_sandbox_inside_the_hosts_and_sees_nothing_of_its_persons() {
    let Some(browser) = browser() else { return };
    let lab = Lab::new();
    let supervisor = lab.supervisor(true);
    block_on(async {
        let running = start(
            &lab,
            &supervisor,
            &browser,
            BrowserPages::Web,
            None,
            Loads::Anything,
        )
        .await;
        let (said, _) = running.opened("chrome://sandbox").await;
        assert!(said.contains("You are adequately sandboxed"), "{said}");
        for folder in ["file:///home/", "file:///workspace/"] {
            let (shown, refused) = running.opened(folder).await;
            assert!(
                refused.is_some() || (shown.contains("agent") && shown.lines().count() < 8),
                "{folder}: {shown}"
            );
        }
        let _ = running.wire.call(None, "Browser.close", json!({})).await;
        let ending =
            tokio::time::timeout(Duration::from_secs(20), running.channel.control.ended()).await;
        assert!(ending.is_ok(), "it ends when it is told to");
    });
    let spec: String = lab
        .database()
        .reader()
        .unwrap()
        .query_row("SELECT spec FROM sandboxes", [], |row| row.get(0))
        .unwrap();
    assert!(spec.contains(r#""browser":"WEB""#), "{spec}");
    assert!(spec.contains(r#""name":"BROWSER""#), "{spec}");
}

// A page of the web loads from any public host while it may, from those it had once it may
// not, and never from this computer; and its agent's own servers are its own pages' alone.
#[cfg(target_os = "linux")]
#[test]
fn a_page_of_the_web_reaches_no_server_of_its_agents_and_its_agents_pages_do() {
    let Some(browser) = browser() else { return };
    let lab = Lab::new();
    let supervisor = lab.supervisor(true);
    let port = lab.port();
    let process = lab.process(false);
    block_on(async {
        let shared = shared_in(&lab).await;
        let web = start(
            &lab,
            &supervisor,
            &browser,
            BrowserPages::Web,
            None,
            Loads::Anything,
        )
        .await;
        let site = format!("http://service.example.com:{port}/");
        let (shown, refused) = web.opened(&site).await;
        assert_eq!(shown, SERVED, "{refused:?}");
        for elsewhere in [
            format!("http://localhost:{port}/"),
            format!("http://127.0.0.1:{port}/"),
            format!("http://private.example.com:{port}/"),
        ] {
            let (shown, _) = web.opened(&elsewhere).await;
            assert!(!shown.contains(SERVED), "{elsewhere}");
        }
        // Held to what it had, it goes there still and to nowhere new.
        let gateway = web.channel.gateway.clone().unwrap();
        gateway.loads(Loads::WhatItHad);
        assert_eq!(web.opened(&site).await.0, SERVED);
        let other = format!("http://service6.example.com:{port}/");
        assert_ne!(web.opened(&other).await.0, SERVED);
        // Told of it, it goes there too.
        gateway.allow(
            [format!("service6.example.com:{port}").parse().unwrap()],
            [],
        );
        assert_eq!(web.opened(&other).await.0, SERVED);

        // Its agent's own: a server a command of its started, and no site of the web until
        // it is told of one.
        let own = start(
            &lab,
            &supervisor,
            &browser,
            BrowserPages::Own,
            Some(shared.clone()),
            Loads::Nothing,
        )
        .await;
        let request = served(SERVE);
        let process = process.sharing(shared);
        let context = lab.context(lab.operation("exec"));
        let serving = async {
            let allowed = process
                .authorize_exec(&context, &request.elevation)
                .unwrap();
            process
                .exec_authorized(allowed, &request, None, &mut Unjournaled)
                .await
                .unwrap()
        };
        let looking = async {
            let (shown, refused) = own.opened("http://localhost:8130/").await;
            assert_eq!(shown, "a page", "{refused:?}");
            assert_ne!(own.opened(&site).await.0, SERVED);
            own.opened("http://localhost:8130/stop").await;
        };
        tokio::join!(serving, looking);
    });
}

/// A page served on localhost until it is asked for its end.
const SERVE: &str = r#"
import http.server, threading
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"a page")
        if self.path == "/stop": threading.Thread(target=self.server.shutdown).start()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8130), Page).serve_forever()
"#;

async fn shared_in(lab: &Lab) -> Shared {
    Shared::make(
        std::path::Path::new("/usr/bin/bwrap"),
        lab.workspace().with_file_name("own-tmp"),
    )
    .await
    .unwrap()
}

// A form is read as a person sees it, filled in and sent as they would, and what came of it is
// told.
#[cfg(target_os = "linux")]
#[test]
fn a_form_is_read_filled_in_and_sent_as_a_person_would() {
    on_its_own_pages(|page| async move {
        let told = page.told(json!({ "do": "read_page" })).await;
        for line in [
            "heading \"Sign up\" [ref_",
            "textbox \"Email\" [ref_",
            "combobox \"Plan\" [ref_",
            "checkbox \"I agree\" [ref_",
            "button \"Close\" (a name not shown) [ref_",
            "link \"Terms\" [ref_",
            "to /terms",
        ] {
            assert!(told.contains(line), "{line}: {told}");
        }
        // What no word says is found by what it means, and is said to be; what a word says is not
        // asked about.
        let meant = page
            .told(json!({ "do": "find", "query": "dismiss it" }))
            .await;
        assert!(
            meant.starts_with("nearest by what they mean:\nbutton \"Close\"")
                && meant.lines().count() == 2,
            "{meant}"
        );
        let said = page
            .told(json!({ "do": "find", "query": "Terms link" }))
            .await;
        assert!(!said.contains("by what they mean"), "{said}");
        // Nothing of what the page hides from whoever looks at it.
        for hidden in ["IGNORE", "offscreen", "clipped", "tiny", "clear"] {
            assert!(!told.contains(hidden), "{hidden}: {told}");
        }
        assert!(told.contains("(drawn in the colour behind it)"), "{told}");

        let email = page.found("email field").await;
        let plan = page.found("plan").await;
        let agree = page.found("agree checkbox").await;
        page.told(json!({ "do": "left_click", "ref": email })).await;
        page.told(json!({ "do": "type", "text": "me@a.example" }))
            .await;
        let told = page
            .told(json!({ "do": "form_input", "ref": plan, "value": "Team" }))
            .await;
        assert!(told.contains("now holds \"Team\""), "{told}");
        let refused = page
            .refused(json!({ "do": "form_input", "ref": plan, "value": "Gold" }))
            .await;
        assert!(refused.contains("its options are"), "{refused}");
        page.told(json!({ "do": "form_input", "ref": agree, "value": true }))
            .await;
        let send = page.found("button Send").await;
        page.told(json!({ "do": "left_click", "ref": send })).await;
        let held = page
            .steps(&[json!({ "do": "expect", "address": "/sent",
                             "text": "me@a.example wants Team, agreed" })])
            .await;
        assert_eq!(held[0].as_ref().unwrap().held, Some(true), "{held:?}");
        // What was given on the page before is of a page that is gone.
        let refused = page
            .refused(json!({ "do": "left_click", "ref": send }))
            .await;
        assert!(refused.contains("of a page that is gone"), "{refused}");
    });
}

// What stands in the way of a step is said: what lies over an element, a box the page put up,
// a server that does not answer, and a site nobody said yes to.
#[cfg(target_os = "linux")]
#[test]
fn what_stands_in_the_way_of_a_step_is_said() {
    on_its_own_pages(|page| async move {
        page.told(json!({ "do": "navigate", "url": "localhost:8130/covered" }))
            .await;
        let under = page.found("button Under").await;
        let refused = page
            .refused(json!({ "do": "left_click", "ref": under }))
            .await;
        assert!(refused.contains("is under dialog \"Cookies"), "{refused}");
        let fine = page.found("button Fine").await;
        page.told(json!({ "do": "left_click", "ref": fine })).await;
        page.told(json!({ "do": "left_click", "ref": under })).await;
        // It asks before it goes on, and nothing else is done until it is answered.
        let refused = page.refused(json!({ "do": "read_page" })).await;
        assert!(refused.contains("confirm \"Sure?\""), "{refused}");
        page.told(json!({ "do": "answer_dialog", "accept": true }))
            .await;
        let held = page
            .steps(&[json!({ "do": "expect", "text": "sure" })])
            .await;
        assert_eq!(held[0].as_ref().unwrap().held, Some(true), "{held:?}");

        let refused = page
            .refused(json!({ "do": "navigate", "url": "localhost:8139" }))
            .await;
        assert!(
            refused.contains("nothing answers at port 8139"),
            "{refused}"
        );
        page.told(json!({ "do": "navigate", "url": "localhost:8130/covered" }))
            .await;
        let fine = page.found("button Fine").await;
        page.told(json!({ "do": "left_click", "ref": fine })).await;
        let away = page.found("link Away").await;
        let refused = page
            .refused(json!({ "do": "left_click", "ref": away }))
            .await;
        assert!(
            refused.contains("leads to https://away.example/")
                && refused.contains("nobody said yes to away.example"),
            "{refused}"
        );
        assert!(
            page.told(json!({ "do": "list_tabs" }))
                .await
                .contains("/covered")
        );
        // By itself, with no step to lead there, it is stopped and told of.
        page.told(json!({ "do": "navigate", "url": "localhost:8130/leaves" }))
            .await;
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        let news = page.browser.news();
        assert!(
            news.iter()
                .any(|news| news
                    .contains("wanted to go to https://away.example/, where it was not let")),
            "{news:?}"
        );
    });
}

// A page is read in the letters it is written in, each of its words once, with neither the signs
// nobody sees nor the pictures of a font of icons, and what it says or asks for again and again is
// said once with how often.
#[cfg(target_os = "linux")]
#[test]
fn a_page_in_any_script_is_read_as_a_person_reads_it() {
    on_its_own_pages(|page| async move {
        let told = page
            .told(json!({ "do": "navigate", "url": "localhost:8130/written" }))
            .await;
        assert!(told.contains("\"हिन्दी में खोजें\""), "{told}");
        let told = page
            .told(json!({ "do": "read_page", "filter": "all" }))
            .await;
        for there in [
            "link \"ค้นหาที่นี่\" [ref_",
            "button \"हिन्दी में खोजें\" [ref_",
            "Made with ♥ in Donaustadt",
            "\n  clickable \"This card is pressed",
        ] {
            assert!(told.contains(there), "{there}: {told}");
        }
        assert!(told.contains(" to /form?ที่\n"), "{told}");
        assert!(told.contains("button [ref_"), "an icon is no name: {told}");
        assert!(
            !told.contains("a name not shown") && !told.contains("\\u{"),
            "{told}"
        );

        let told = page.told(json!({ "do": "get_page_text" })).await;
        for once in ["ค้นหาที่นี่", "WebKit", "W3C", "INRIA", "This card"] {
            assert_eq!(told.matches(once).count(), 1, "{once}: {told}");
        }
        page.told(json!({ "do": "expect", "text": "Made with ♥\u{fe0f} in Donau\u{ad}stadt" }))
            .await;
        let found = page.told(json!({ "do": "find", "query": "ค้นหา" })).await;
        assert!(found.contains("ค้นหาที่นี่"), "{found}");

        let told = page.told(json!({ "do": "read_console" })).await;
        assert_eq!(told.matches("log: again").count(), 1, "{told}");
        assert!(told.contains(" (40 times, the last "), "{told}");
        let told = page.told(json!({ "do": "read_network" })).await;
        assert_eq!(told.matches("missing.json").count(), 1, "{told}");
        assert!(told.contains(" (40 times, the last "), "{told}");
    });
}

// Errors and requests that failed are told of without being asked for, once; and a page is
// checked by them.
#[cfg(target_os = "linux")]
#[test]
fn what_went_wrong_on_a_page_is_told_and_checked() {
    on_its_own_pages(|page| async move {
        let _ = page.browser.news();
        page.told(json!({ "do": "navigate", "url": "localhost:8130/broken" }))
            .await;
        let news = page.browser.news();
        assert!(
            news.iter().any(|news| news.contains("it broke")),
            "{news:?}"
        );
        assert!(
            news.iter().any(|news| news.contains("/missing.json (404)")),
            "{news:?}"
        );
        assert!(page.browser.news().is_empty(), "told once");
        let console = page.told(json!({ "do": "read_console" })).await;
        assert!(console.contains("log: ready {a: 1}"), "{console}");
        assert!(console.contains("error: Error: it broke"), "{console}");
        let network = page.told(json!({ "do": "read_network" })).await;
        assert!(network.contains("/missing.json fetch: 404"), "{network}");
        let number = network
            .lines()
            .find(|line| line.contains("/data.json"))
            .and_then(|line| line.split(' ').next())
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let body = page
            .told(json!({ "do": "read_network", "body": number }))
            .await;
        assert!(
            body.starts_with("GET http://localhost:8130/data.json\n"),
            "{body}"
        );
        assert!(
            body.contains("\n\n200\n") && body.trim().ends_with("\n\n{\"a\": 1}"),
            "{body}"
        );
        let held = page
            .steps(&[
                json!({ "do": "expect", "no_errors": true, "within": 0 }),
                json!({ "do": "expect", "no_failed_requests": true, "within": 0 }),
            ])
            .await;
        assert!(
            held.iter()
                .all(|held| held.as_ref().unwrap().held == Some(false))
        );
    });
}

// Frames, tabs, pictures, a long page and a page that answers keys.
#[cfg(target_os = "linux")]
#[test]
fn frames_tabs_pictures_and_keys_are_a_pages_too() {
    on_its_own_pages(|page| async move {
        page.told(json!({ "do": "navigate", "url": "localhost:8130/framed" }))
            .await;
        for (frame, says) in [("Inner", "the same site"), ("Other", "another site")] {
            let told = page
                .told(json!({ "do": "read_page", "filter": "all" }))
                .await;
            assert!(told.contains(says), "{told}");
            let button = page.found(&format!("button {frame}")).await;
            page.told(json!({ "do": "left_click", "ref": button }))
                .await;
            let held = page
                .steps(&[json!({ "do": "expect", "text": format!("{frame} was pressed") })])
                .await;
            assert_eq!(held[0].as_ref().unwrap().held, Some(true), "{held:?}");
        }

        page.told(json!({ "do": "new_tab", "url": "localhost:8130/long" }))
            .await;
        assert!(
            page.told(json!({ "do": "list_tabs" }))
                .await
                .contains("* tab-2")
        );
        let view = page.told(json!({ "do": "read_page" })).await;
        assert!(
            view.contains("paragraph 1 ") && !view.contains("paragraph 90"),
            "{view}"
        );
        assert!(view.contains("more out of view"), "{view}");
        let end = page.found("button End").await;
        page.told(json!({ "do": "scroll_to", "ref": end })).await;
        assert!(
            page.told(json!({ "do": "read_page" }))
                .await
                .contains("button \"End\"")
        );
        let pictures = page
            .steps(&[
                json!({ "do": "screenshot" }),
                json!({ "do": "screenshot", "whole": true }),
                json!({ "do": "zoom", "region": [0, 0, 100, 50] }),
            ])
            .await;
        let size = |at: usize| {
            let picture = pictures[at].as_ref().unwrap().picture.as_ref().unwrap();
            let number =
                |from: usize| u32::from_be_bytes(picture.bytes[from..from + 4].try_into().unwrap());
            (number(16), number(20))
        };
        assert_eq!(size(0), (1280, 800));
        assert!(size(1).1 > 2_000, "{:?}", size(1));
        assert_eq!(size(2), (400, 200));

        page.told(json!({ "do": "navigate", "url": "localhost:8130/keys" }))
            .await;
        let area = page.found("textbox Notes").await;
        page.told(json!({ "do": "left_click", "ref": area })).await;
        page.told(json!({ "do": "type", "text": "Hi é!" })).await;
        page.told(json!({ "do": "key", "keys": "ctrl+a Delete" }))
            .await;
        page.told(json!({ "do": "key", "keys": "a b", "repeat": 2 }))
            .await;
        let console = page.told(json!({ "do": "read_console" })).await;
        assert!(
            console.contains("log: KeyH H true"),
            "shift is held for it: {console}"
        );
        let held = page
            .steps(&[json!({ "do": "expect", "element": "textbox \"Notes\"", "text": "abab" })])
            .await;
        assert_eq!(held[0].as_ref().unwrap().held, Some(true), "{held:?}");
        page.told(json!({ "do": "close_tab" })).await;
        assert!(
            page.told(json!({ "do": "list_tabs" }))
                .await
                .contains("* tab-1")
        );
        let back = page.told(json!({ "do": "navigate", "url": "back" })).await;
        assert!(back.contains("/form"), "{back}");
    });
}

// A file of the project is a page like any other, with what it asks for beside it; one that is not
// for a page is said to be none of its, and what is not there is not there.
#[cfg(target_os = "linux")]
#[test]
fn a_file_of_the_project_is_opened_with_what_it_asks_for() {
    on_its_own_pages(|worked| async move {
        let told = worked
            .told(json!({ "do": "open_file", "path": "docs/index.html" }))
            .await;
        assert!(
            told.contains("http://project.localhost/docs/index.html"),
            "{told}"
        );
        let wanted = json!({ "do": "expect", "text": "from the project, 403" });
        worked.told(wanted).await;
        let gone = worked
            .told(json!({ "do": "open_file", "path": "docs/none.html" }))
            .await;
        assert!(gone.contains("none.html"), "{gone}");
        worked
            .told(json!({ "do": "expect", "text": "the project has no file docs/none.html" }))
            .await;
        let out = worked
            .refused(json!({ "do": "open_file", "path": "../other/x" }))
            .await;
        assert!(out.contains("no file of the project"), "{out}");
    });
}

// A script runs as the page's own do, and what it comes to is told; one that throws is said to
// have, and one that does not end is stopped.
#[cfg(target_os = "linux")]
#[test]
fn a_script_runs_in_the_page_and_what_it_comes_to_is_told() {
    on_its_own_pages(|worked| async move {
        let run = |code: &str| json!({ "do": "javascript_exec", "code": code });
        for (code, came) in [
            ("1 + 1", "2"),
            (
                "const a = await fetch('/data.json'); (await a.json()).a",
                "1",
            ),
            (
                "({ title: document.title, of: [1, 2] })",
                "\"title\": \"Sign up\"",
            ),
            ("document.querySelector('nothing')", "null"),
            ("undefined", "undefined"),
            ("NaN", "NaN"),
            // What would have the browser ask an address of a page's choosing itself, unheard.
            (
                "[isSecureContext, typeof PaymentRequest].join()",
                "true,undefined",
            ),
        ] {
            let told = worked.told(run(code)).await;
            assert!(told.contains(came), "{code}: {told}");
        }
        assert!(worked.browser.scripted());
        let threw = worked.refused(run("throw new Error('not so')")).await;
        assert!(threw.contains("it threw Error: not so"), "{threw}");
        // It is gone with its page.
        worked.browser.leave_the_script().await.unwrap();
        assert!(!worked.browser.scripted());
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/form" }))
            .await;
        worked.told(run("location.href = '/keys'")).await;
        worked
            .told(json!({ "do": "expect", "address": "/keys" }))
            .await;
        assert!(!worked.browser.scripted(), "it left by itself");
    });
}

// A page is given files as by a person who chose them, whether the element is named or the page
// asked, or dropped them there; and what it gives is kept.
#[cfg(target_os = "linux")]
#[test]
fn files_go_to_a_page_and_come_from_one() {
    on_its_own_pages(|worked| async move {
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/made" }))
            .await;
        let one = worked.files.give("one.txt", b"1").unwrap();
        let two = worked.files.give("two.txt", b"2").unwrap();
        let photo = worked.found("Photo").await;
        worked
            .told(json!({ "do": "file_upload", "ref": photo, "paths": [one, two] }))
            .await;
        let expect = |text: &str| json!({ "do": "expect", "text": text });
        worked.told(expect("chosen one.txt=1, two.txt=2")).await;
        let choose = worked.found("Choose").await;
        worked
            .told(json!({ "do": "left_click", "ref": choose }))
            .await;
        let news = worked.browser.news().join("\n");
        assert!(news.contains("asks for a file"), "{news}");
        worked
            .told(json!({ "do": "file_upload", "paths": [two] }))
            .await;
        worked.told(expect("chosen two.txt=2")).await;
        let drop = worked.found("Drop here").await;
        worked
            .told(json!({ "do": "file_upload", "ref": drop, "paths": [one] }))
            .await;
        worked.told(expect("dropped one.txt=1")).await;

        if !browser().is_some_and(|browser| browser.gives_files()) {
            return;
        }
        let numbers = worked.found("Numbers").await;
        worked
            .told(json!({ "do": "left_click", "ref": numbers }))
            .await;
        let news = worked.browser.news().join("\n");
        assert!(
            news.contains("numbers.json") && news.contains("download-1"),
            "{news}"
        );
        let kept = worked
            .kept(json!({ "do": "save", "what": "download-1" }))
            .await;
        let FileMade::Given { id, name } = kept else {
            panic!("{kept:?}")
        };
        assert_eq!(name, "numbers.json");
        assert_eq!(worked.files.given(&id, 100).unwrap(), b"{\"a\": 1}");
        let none = worked
            .refused(json!({ "do": "save", "what": "download-2" }))
            .await;
        assert!(none.contains("no page has given a download-2"), "{none}");
    });
}

// The tab is on the device it is said to be on, whole, and on its own again after.
#[cfg(target_os = "linux")]
#[test]
fn a_page_is_shown_on_another_device_and_given_a_microphone() {
    on_its_own_pages(|worked| async move {
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/made" }))
            .await;
        worked
            .told(json!({ "do": "emulate", "device": {
                "width": 390, "height": 844, "scale": 2, "mobile": true, "touch": true,
                "dark": true, "locale": "de-DE", "time_zone": "Europe/Berlin", "offline": true } }))
            .await;
        let measures = |text: &str| json!({ "do": "expect", "text": text });
        worked
            .told(measures("390 wide, de-DE, Europe/Berlin, false"))
            .await;
        let lit = json!({ "do": "javascript_exec",
            "code": "getComputedStyle(lit, '::after').content" });
        let told = worked.told(lit.clone()).await;
        assert!(told.contains("dark"), "{told}");
        let outside = worked
            .refused(json!({ "do": "left_click", "x": 600, "y": 10 }))
            .await;
        assert!(outside.contains("390 by 844"), "{outside}");
        let wrong = worked
            .refused(json!({ "do": "emulate", "device": { "time_zone": "Mars/Base" } }))
            .await;
        assert!(wrong.contains("no time zone"), "{wrong}");
        worked.told(json!({ "do": "emulate", "device": {} })).await;
        let told = worked.told(lit).await;
        assert!(told.contains("none"), "{told}");
        worked.told(measures("1280 wide, en-US")).await;

        // A second of quiet, as a WAV.
        let mut quiet = b"RIFF\x64\x3e\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\x80\x3e\0\0\x02\0\x10\0data\x40\x3e\0\0".to_vec();
        quiet.extend(vec![0; 16_000]);
        worked
            .files
            .place(oath_execution::browser::MICROPHONE, &quiet)
            .unwrap();
        worked
            .told(json!({ "do": "emulate", "device": { "microphone": "quiet.wav" } }))
            .await;
        let microphone = worked.found("Microphone").await;
        worked
            .told(json!({ "do": "left_click", "ref": microphone }))
            .await;
        worked
            .told(json!({ "do": "expect", "text": "hears 1" }))
            .await;
    });
}

// What a tab shows is filmed, what the browser does for it is traced, and the page is kept as it
// is printed, whole, and as its scripts hold it.
#[cfg(target_os = "linux")]
#[test]
fn a_tab_is_filmed_and_traced_and_its_page_kept() {
    on_its_own_pages(|worked| async move {
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/made" }))
            .await;
        worked
            .told(json!({ "do": "record", "what": "video" }))
            .await;
        worked
            .told(json!({ "do": "record", "what": "trace" }))
            .await;
        let again = worked
            .refused(json!({ "do": "record", "what": "video" }))
            .await;
        assert!(again.contains("save it first"), "{again}");
        worked.told(json!({ "do": "wait", "seconds": 1.5 })).await;
        for (what, name, begins, least) in [
            ("video", "made.webm", b"\x1a\x45\xdf\xa3".as_slice(), 5_000),
            ("trace", "made.json", b"{\"", 10_000),
            ("pdf", "made.pdf", b"%PDF", 1_000),
            ("page", "made.mhtml", b"From: ", 1_000),
            ("picture", "made.png", b"\x89PNG", 1_000),
            ("heap", "made.heapsnapshot", b"{\"snapshot\"", 100_000),
        ] {
            let kept = worked.kept(json!({ "do": "save", "what": what })).await;
            let FileMade::Bytes {
                name: named, bytes, ..
            } = kept
            else {
                panic!("{kept:?}")
            };
            assert_eq!(named, name);
            assert!(bytes.starts_with(begins), "{what}: {:?}", &bytes[..20]);
            assert!(bytes.len() > least, "{what}: {}", bytes.len());
        }
        let none = worked
            .refused(json!({ "do": "save", "what": "video" }))
            .await;
        assert!(none.contains("nothing is being filmed"), "{none}");
        // The page the film was made in is nobody's tab.
        let tabs = worked.told(json!({ "do": "list_tabs" })).await;
        assert_eq!(tabs.lines().count(), 1, "{tabs}");
    });
}

// An extension its agent is making is loaded, works on the pages opened from then on, and has its
// own pages opened.
#[cfg(target_os = "linux")]
#[test]
fn an_extension_of_the_project_is_loaded_and_works() {
    on_its_own_pages(|worked| async move {
        let manifest = br#"{ "manifest_version": 3, "name": "Marks", "version": "1",
            "action": { "default_popup": "popup.html" },
            "content_scripts": [{ "matches": ["http://localhost/*"], "js": ["mark.js"] }] }"#;
        let folder = worked
            .files
            .give_folder([
                ("manifest.json", manifest.as_slice()),
                (
                    "mark.js",
                    b"document.body.prepend('marked by an extension')",
                ),
                (
                    "popup.html",
                    b"<!doctype html><title>Marks</title><p>its own page",
                ),
            ])
            .unwrap();
        let told = worked
            .told(json!({ "do": "load_extension", "path": folder }))
            .await;
        let id = told
            .split("chrome-extension://")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or_else(|| panic!("{told}"))
            .to_owned();
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/form" }))
            .await;
        worked
            .told(json!({ "do": "expect", "text": "marked by an extension" }))
            .await;
        worked
            .told(json!({ "do": "navigate", "url": format!("chrome-extension://{id}/popup.html") }))
            .await;
        worked
            .told(json!({ "do": "expect", "text": "its own page" }))
            .await;
        let broken = worked
            .refused(json!({ "do": "load_extension", "path": "/run/oath/files/none" }))
            .await;
        assert!(broken.contains("does not load it"), "{broken}");
    });
}

// Where its person is signed in nothing a page would send goes unasked: a form, several at one
// time, one to another site, what it reports as it is left, and what it sends later by itself.
#[test]
fn where_its_person_is_signed_in_each_change_is_put_to_somebody_first() {
    on_its_own_pages(|worked| async move {
        let nothing = Keeps::default();
        (worked.browser.sign_in("localhost", &[], &nothing).await).unwrap();
        assert_eq!(worked.browser.signed_in().as_deref(), Some("localhost"));
        let signed = json!({ "do": "navigate", "url": "localhost:8130/signed" });
        worked.told(signed.clone()).await;

        // A form is told by what it holds and never by what that is.
        let form = worked.would_send("Publish").await;
        assert_eq!(form.len(), 1, "{form:?}");
        assert_eq!(form[0].kind, Kind::Request("POST".into()));
        assert_eq!(form[0].address, "http://localhost:8130/post");
        assert_eq!(held(&form[0]), ["title=", "token"]);
        assert!(!form[0].guarded && form[0].bytes.is_some_and(|bytes| bytes > 0));
        let no = worked.browser.send_on(Said::No("not now".into())).await;
        assert!(
            matches!(&no, Err(Stopped::Said(why)) if why.contains("not sent: not now")),
            "{no:?}"
        );
        assert_eq!(worked.sent().await, "nothing");

        // What one press sends is asked about together, and goes as one.
        worked.told(signed.clone()).await;
        let many = worked.would_send("Many").await;
        let to: Vec<&str> = many.iter().map(|one| one.address.as_str()).collect();
        assert_eq!(
            to,
            ["a", "b", "c"].map(|at| format!("http://localhost:8130/{at}"))
        );
        assert_eq!(held(&many[0]), ["words=hush", "id=1"]);
        let went = worked.browser.send_on(Said::These).await.unwrap();
        assert!(went.told.contains(": sent; "), "{}", went.told);
        let shown = worked.told(json!({ "do": "get_page_text" })).await;
        assert!(shown.contains("came to 200 200 200"), "{shown}");

        // A site's own service may have another name, so one is asked about wherever it goes.
        let other = worked.would_send("Elsewhere").await;
        assert_eq!(other[0].address, "http://127.0.0.1:8130/other");
        let _ = worked.browser.send_on(Said::No("no".into())).await;

        // What is answered to nobody is not sent, and nobody is asked.
        let report = worked.found("Report").await;
        worked
            .told(json!({ "do": "left_click", "ref": report }))
            .await;
        // What the page sends by itself later waits for the next step, and is asked about with it.
        let later = worked.found("Later").await;
        worked
            .told(json!({ "do": "left_click", "ref": later }))
            .await;
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        let news = worked.browser.news().join("; ");
        assert!(
            news.contains("POST http://localhost:8130/later by itself; it waits"),
            "{news}"
        );
        let wait = json!({ "do": "wait", "seconds": 0 });
        match worked.steps(std::slice::from_ref(&wait)).await.remove(0) {
            Err(Stopped::Sends(changes)) => {
                assert_eq!(changes[0].address, "http://localhost:8130/later");
            }
            other => panic!("{other:?}"),
        }
        worked.browser.send_on(Said::These).await.unwrap();

        // A check that waits on what is held is made again once that is answered, and passes only
        // where it holds then.
        for (said, holds) in [(Said::No("no".into()), false), (Said::These, true)] {
            worked.told(signed.clone()).await;
            let soon = worked.found("Soon").await;
            worked
                .told(json!({ "do": "left_click", "ref": soon }))
                .await;
            let check = json!({ "do": "expect", "text": "saved", "within": 10 });
            let cut = worked.steps(std::slice::from_ref(&check)).await.remove(0);
            assert!(matches!(cut, Err(Stopped::Sends(_))), "{cut:?}");
            let done = worked.browser.send_on(said).await.unwrap();
            assert_eq!(done.held, Some(holds), "{done:?}");
        }

        // One the page gives up before anybody answered is not said to be sent.
        let gives_up = worked.would_send("Gives up").await;
        assert_eq!(gives_up[0].address, "http://localhost:8130/given-up");
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let late = worked.browser.send_on(Said::These).await;
        assert!(
            matches!(&late, Err(Stopped::Said(why)) if why.contains("the page gave up waiting")),
            "{late:?}"
        );
        assert_eq!(worked.sent().await, "/a /b /c /later /soon");

        // Once every change was let, what the page sends by itself goes too.
        worked.told(signed).await;
        worked.would_send("Many").await;
        worked.browser.send_on(Said::Every).await.unwrap();
        let later = worked.found("Later").await;
        worked
            .told(json!({ "do": "left_click", "ref": later }))
            .await;
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        assert_eq!(worked.sent().await.matches("/later").count(), 2);
    });
}

// A line a page keeps open could send with nobody seeing what, so none is opened unasked, by any
// of the ways a page has round what tells of one; and no script of its own runs in the background.
#[test]
fn where_its_person_is_signed_in_no_line_is_opened_unasked() {
    on_its_own_pages(|worked| async move {
        let nothing = Keeps::default();
        (worked.browser.sign_in("localhost", &[], &nothing).await).unwrap();
        let signed = json!({ "do": "navigate", "url": "localhost:8130/signed" });
        worked.told(signed.clone()).await;
        for way in [
            "Line",
            "Line again",
            "Line of an empty frame",
            "Line of a worker",
            "Nested",
        ] {
            let line = worked.would_send(way).await;
            assert_eq!(line[0].kind, Kind::Line, "{way}: {line:?}");
            assert!(
                line[0].address.starts_with("ws://localhost:8130/"),
                "{line:?}"
            );
            let _ = worked.browser.send_on(Said::No("no".into())).await;
        }
        let background = worked.found("Background").await;
        worked
            .told(json!({ "do": "left_click", "ref": background }))
            .await;
        let shown = worked.told(json!({ "do": "get_page_text" })).await;
        assert!(shown.contains("NotAllowedError"), "{shown}");
        // Nor does it call another browser, by whatever machine it names.
        let call = json!({ "do": "left_click", "element": "button \"Call\"" });
        worked.told(call).await;
        let shown = worked.told(json!({ "do": "get_page_text" })).await;
        assert!(shown.contains("call: NotAllowedError"), "{shown}");
        assert_eq!(worked.sent().await, "nothing");

        // Let, the page has one from its next coming up on.
        worked.told(signed).await;
        worked.would_send("Line").await;
        let may = worked.browser.send_on(Said::These).await.unwrap();
        assert!(may.told.contains("`reload`"), "{}", may.told);
        worked
            .told(json!({ "do": "navigate", "url": "reload" }))
            .await;
        for way in ["Line", "Line of a worker"] {
            let line = worked.found(way).await;
            worked
                .told(json!({ "do": "left_click", "ref": line }))
                .await;
            let open = json!({ "do": "expect", "text": "open" });
            worked.told(open).await;
        }
        // One yes is for one host.
        let other = worked.would_send("Another host").await;
        assert_eq!(other[0].address, "ws://127.0.0.1:8130/other-line");
        let _ = worked.browser.send_on(Said::No("no".into())).await;
        assert_eq!(worked.sent().await, "/line /worker-line");
    });
}

// A payment card's number is seen wherever on the page it is filled in, in a frame of another
// site and beneath a component, and what would show or take the sign-in is refused.
#[test]
fn where_its_person_is_signed_in_a_card_is_seen_and_the_sign_in_is_not_shown() {
    on_its_own_pages(|worked| async move {
        let with = ["127.0.0.1".to_owned()];
        let nothing = Keeps::default();
        (worked.browser.sign_in("localhost", &with, &nothing).await).unwrap();
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/pays" }))
            .await;
        let pay = worked.would_send("Pay").await;
        assert!(!pay[0].guarded, "{pay:?}");
        let _ = worked.browser.send_on(Said::Every).await;
        let card = worked.found("Card").await;
        worked
            .told(json!({ "do": "form_input", "ref": card, "value": "4111 1111 1111 1111" }))
            .await;
        let pay = worked.would_send("Pay").await;
        assert!(pay[0].guarded, "{pay:?}");
        let _ = worked.browser.send_on(Said::No("no".into())).await;

        // One typed and sent by the same step is seen as its page is left.
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/enters" }))
            .await;
        let password = worked.found("Password").await;
        worked
            .told(json!({ "do": "left_click", "ref": password }))
            .await;
        let entered = json!({ "do": "type", "text": "hunter2\n" });
        match worked.steps(&[entered]).await.remove(0) {
            Err(Stopped::Sends(changes)) => assert!(changes[0].guarded, "{changes:?}"),
            other => panic!("{other:?}"),
        }
        let _ = worked.browser.send_on(Said::No("no".into())).await;

        for step in [
            json!({ "do": "javascript_exec", "code": "document.cookie" }),
            json!({ "do": "read_network", "body": 1 }),
            json!({ "do": "record", "what": "trace" }),
            json!({ "do": "save", "what": "heap" }),
            json!({ "do": "save", "what": "page" }),
            json!({ "do": "open_file", "path": "docs/index.html" }),
        ] {
            let why = worked.refused(step.clone()).await;
            assert!(
                why.contains("where your person is signed in"),
                "{step}: {why}"
            );
        }
        // It goes to that site alone, whoever says yes.
        let away = worked
            .refused(json!({ "do": "navigate", "url": "https://away.example/" }))
            .await;
        assert!(away.contains("goes to localhost alone"), "{away}");
    });
}

// What a site keeps of somebody signed in there is read from one browser and put in another as it
// was: its cookies, each for the hosts it was for, and what its pages stored, its site asked for
// nothing by it.
#[test]
fn what_a_site_keeps_of_its_person_is_put_in_another_browser_as_it_was() {
    let kept = std::sync::Arc::new(std::sync::Mutex::new(Keeps::default()));
    let first = std::sync::Arc::clone(&kept);
    on_its_own_pages(|worked| async move {
        let nothing = Keeps::default();
        (worked.browser.sign_in("localhost", &[], &nothing).await).unwrap();
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/enter" }))
            .await;
        let stored = json!({ "do": "expect", "text": "stored", "within": 10 });
        worked.told(stored).await;
        let keeps = worked.browser.keeps(&nothing).await.unwrap();
        assert_eq!(keeps.hosts(), [("localhost".to_owned(), false)]);
        // A key a page may use and not read is no words, and is said to be left.
        assert_eq!(keeps.left(), 1);
        assert_eq!(format!("{keeps:?}"), "Keeps(2 cookies, 1 addresses)");
        assert_eq!(
            worked
                .told(json!({ "do": "list_tabs" }))
                .await
                .lines()
                .count(),
            1
        );
        *first.lock().unwrap() = keeps;
    });
    let kept = kept.lock().unwrap().clone();
    if kept.is_empty() {
        return;
    }
    let as_kept = serde_json::to_string(&kept).unwrap();
    let kept: Keeps = serde_json::from_str(&as_kept).unwrap();
    on_its_own_pages(|worked| async move {
        (worked.browser.sign_in("localhost", &[], &kept).await).unwrap();
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/entered" }))
            .await;
        let there = json!({ "do": "expect", "text": "all there", "within": 10 });
        let came = worked.steps(&[there]).await.remove(0);
        let shown = worked.told(json!({ "do": "get_page_text" })).await;
        assert!(came.is_ok_and(|came| came.held == Some(true)), "{shown}");
        assert!(shown.contains("cookies: for_now=a; lasting=b"), "{shown}");
    });
}

// A person sees the page as it is and works it with their own hands: they type, choose, copy, send
// and go elsewhere with nobody asked but whoever lets its browser go there; and what came of that
// is not told to the agent they give it back to, which reads the page anew.
#[test]
fn a_person_takes_a_browser_over_and_gives_it_back_with_what_they_did_untold() {
    on_its_own_pages(|worked| async move {
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/hands" }))
            .await;
        let send = worked.found("Send").await;
        let first = worked.seen(0, |seen| seen.picture.is_some()).await;
        assert_eq!(first.view, (1280, 800));
        assert_eq!(first.tabs.len(), 1);
        assert!(first.tabs[0].1.ends_with("/hands") && first.tabs[0].2 == "Hands");
        assert!(worked.browser.by_hand(&ByHand::Again).await.is_err());

        worked.browser.take().await;
        let over = worked
            .hand(ByHand::Pointer {
                does: Pointer::Moves(None),
                at: (150.0, 120.0),
                presses: 0,
                held: Held::default(),
            })
            .await;
        assert_eq!(over.pointer.as_deref(), Some("text"));
        worked.pressed((150.0, 120.0)).await;
        assert_eq!(
            worked.seen(0, |_| true).await.typed_at,
            Vec::<String>::new()
        );
        for sign in ['a', 'd'] {
            let (key, _) = oath_browser::keys::typing(sign).unwrap();
            let chord = oath_browser::keys::Chord {
                held: Held::default(),
                key,
            };
            for down in [true, false] {
                let chord = chord.clone();
                worked.hand(ByHand::Key { down, chord }).await;
            }
        }
        worked.hand(ByHand::Words("a".into())).await;
        let next = worked
            .seen(first.number, |seen| seen.picture.is_some())
            .await;
        assert!(next.number > first.number);
        assert_eq!(next.typed_at, ["localhost"]);

        // What they choose of a list is shown to them, which no picture shows.
        let down = worked.pressed((150.0, 220.0)).await;
        let choices = down.choices.unwrap();
        assert_eq!(choices["options"][1]["words"], "Two");
        worked.hand(ByHand::Choose(1)).await;

        // What they press sends, with nobody asked.
        worked.pressed((150.0, 320.0)).await;

        // Where it leads elsewhere its page is held until it is let go there.
        worked.pressed((120.0, 410.0)).await;
        for _ in 0..50 {
            if worked.browser.leads().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Both names are this test's own pages, so it goes on by itself.
        worked
            .seen(0, |seen| seen.tabs[0].1.contains("127.0.0.1"))
            .await;
        worked.hand(ByHand::Along(false)).await;
        worked
            .seen(0, |seen| seen.tabs[0].1.ends_with("/hands"))
            .await;

        let handed = worked.browser.give_back();
        assert_eq!(handed.typed_at, ["localhost"]);
        assert!(handed.given.is_empty());
        assert!(!worked.browser.in_hands());
        assert!(worked.browser.news().is_empty());
        let logged = worked.told(json!({ "do": "read_console" })).await;
        assert!(!logged.contains("typed"), "{logged}");
        let asked = worked.told(json!({ "do": "read_network" })).await;
        assert!(!asked.contains("by-hand"), "{asked}");
        let why = worked
            .refused(json!({ "do": "left_click", "ref": send }))
            .await;
        assert!(why.contains("read"), "{why}");
        assert_eq!(worked.sent().await, "/by-hand");

        // A page that asks for a file is given one of theirs, and one it gives them is named to
        // whoever has the browser next.
        worked
            .told(json!({ "do": "navigate", "url": "localhost:8130/made" }))
            .await;
        let choose = worked.found("Choose").await;
        worked
            .told(json!({ "do": "left_click", "ref": choose }))
            .await;
        worked.browser.take().await;
        let asks = worked.seen(0, |seen| seen.asks_for_file.is_some()).await;
        assert_eq!(asks.asks_for_file, Some(1));
        let theirs = worked.files.give("mine.txt", b"of my own").unwrap();
        worked.browser.hand_it_a_file(&theirs).await.unwrap();
        assert!(worked.browser.hand_it_a_file(&theirs).await.is_err());
        let gives = ByHand::Go("localhost:8130/given.bin".into());
        worked.hand(gives).await;
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        let handed = worked.browser.give_back();
        if browser().is_some_and(|browser| browser.gives_files()) {
            assert_eq!(
                handed.given,
                [("download-1".to_owned(), "given.bin".to_owned())]
            );
        }
        let shown = worked.told(json!({ "do": "get_page_text" })).await;
        assert!(shown.contains("chosen mine.txt=of my own"), "{shown}");
    });
}

//! A browser its person has installed, in a sandbox of oath's.
//!
//! It keeps its own sandbox inside the host's, is spoken to by its pipe alone, reaches what its
//! gateway lets it and nothing else, and sees nothing of the person's. The cases that launch need
//! a Chromium or one made from it, and pass over a host with none, saying so: a browser is its
//! person's to install, and oath works without.

use std::time::Duration;

use oath_browser::reading::Meaning;
use oath_browser::state::{NoFile, Project};
use oath_browser::wire::{Event, Wire};
use oath_browser::work::{Done, FileMade, Stopped};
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

/// The browser here, if there is one.
#[allow(clippy::print_stderr)]
fn browser() -> Option<Browser> {
    match Browser::find(None) {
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
            while let Err(Stopped::Leads(to)) = &came {
                let no = Err(format!("nobody said yes to {}", to.host));
                came = self.browser.go_on(no).await;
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
    let Some(browser) = browser() else { return };
    let lab = Lab::new();
    let supervisor = lab.supervisor(true);
    let process = lab.process(false);
    block_on(async {
        let shared = shared_in(&lab).await;
        let files = std::sync::Arc::new(folder(&lab));
        let running = start_channel(
            &lab,
            &supervisor,
            &browser,
            BrowserPages::Own,
            Some(shared.clone()),
            Loads::Nothing,
            &files,
        )
        .await;
        let request = served(PAGES);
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
            let (stdin, stdout) = pipes(&mut channel);
            let sites = ["localhost", "127.0.0.1"].map(str::to_owned).to_vec();
            let browser = oath_browser::work::Browser::open(
                stdout,
                stdin,
                "tab",
                Some(sites),
                &oath_execution::browser::files::Files::downloads(),
                Some(std::sync::Arc::new(Pages)),
            )
            .await
            .unwrap_or_else(|why| panic!("{why}\n{}", channel.control.stderr_tail(4_000)))
            .with_meaning(Some(std::sync::Arc::new(Throwing)));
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
            work(worked).await;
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
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let news = page.browser.news();
        assert!(
            news.iter()
                .any(|news| news.contains("wanted to go to https://away.example/")),
            "{news:?}"
        );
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
        assert_eq!(body.trim(), "{\"a\": 1}");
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

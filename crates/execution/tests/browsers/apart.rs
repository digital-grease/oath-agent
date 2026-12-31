//! Whom the pages of each browser reach: the web's nobody's machine, those of a machine no page of the
//! web beside them, the agent's own no page of the web that asks this computer; and what somebody said
//! yes to, and that alone, going on however many questions follow.

use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use oath_core::egress::NetworkDestination as To;
use oath_execution::egress::Told;

use super::*;

/// Pages, each by its host, or by its host and path where it is not every one of that host's: its
/// words, or `302` and where that sends whoever asks.
pub(super) type Web = &'static [(&'static str, &'static str)];

/// Where each of these hosts is.
pub(super) const NAMES: &[(&str, &str)] = &[
    ("shop.example", "93.184.215.14"),
    ("evil.example", "93.184.215.14"),
    ("pay.example", "93.184.215.14"),
    ("bank.example", "93.184.215.14"),
    ("nas.local", "192.168.77.5"),
];

/// Serve `pages`, and what each was asked for.
pub(super) fn serves(pages: Web) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&asked);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || {
                let mut buffer = vec![0; 64 * 1024];
                let Ok(read) = stream.read(&mut buffer) else {
                    return;
                };
                let said = String::from_utf8_lossy(&buffer[..read]).to_lowercase();
                let host = said.lines().find_map(|line| line.strip_prefix("host: "));
                let host = host.unwrap_or_default().to_owned();
                let mut line = said.lines().next().unwrap_or_default().split(' ');
                let (method, path) = (line.next().unwrap_or_default(), line.next());
                let whole = format!("{host}{}", path.unwrap_or_default());
                let is_a_line = said.contains("upgrade: websocket");
                if !whole.ends_with("favicon.ico") {
                    let kind = if is_a_line { "line" } else { method };
                    kept.lock().unwrap().push(format!("{kind} {whole}"));
                }
                let find = |at: &str| pages.iter().find(|(of, _)| *of == at);
                let page = find(&whole).or_else(|| find(&host));
                let page = page.map_or("nothing", |(_, page)| *page);
                let _ = match page.strip_prefix("302 ") {
                    Some(to) => write!(
                        stream,
                        "HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\n\
                         connection: close\r\n\r\n"
                    ),
                    None => write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\
                         connection: close\r\n\r\n{page}",
                        page.len()
                    ),
                };
            });
        }
    });
    (at, asked)
}

/// A browser for `which` pages at `pages`, let go to `sites`, as the host runs one, worked by `work`,
/// which is given its gateway and what was asked for.
fn at<F>(
    which: BrowserPages,
    pages: Web,
    sites: &'static [&'static str],
    work: impl FnOnce(Worked, Told, Arc<Mutex<Vec<String>>>) -> F,
) where
    F: std::future::Future<Output = ()>,
{
    let Some(browser) = browser() else { return };
    let (served, asked) = serves(pages);
    let lab = Lab::of_the_web(NAMES, served);
    let supervisor = lab.supervisor(true);
    block_on(async {
        let files = Arc::new(folder(&lab));
        let loads = Loads::Anything;
        let mut channel =
            start_channel(&lab, &supervisor, &browser, which, None, loads, &files).await;
        let gateway = channel.gateway.clone().unwrap();
        let (stdin, stdout) = pipes(&mut channel);
        let whose = match which {
            BrowserPages::Near => Whose::Near,
            _ => Whose::Web,
        };
        let downloads = Files::downloads();
        let browser =
            oath_browser::work::Browser::open(stdout, stdin, Some(whose), &downloads, None)
                .await
                .unwrap();
        for site in sites {
            browser.allow(site);
        }
        let worked = Worked {
            browser,
            files,
            channel,
        };
        work(worked, gateway, asked).await;
    });
}

/// The machine is let, by its name and where it was found, as the host has a gateway let one.
fn the_machine() -> Vec<To> {
    ["nas.local:80", "192.168.77.5:80"]
        .map(|at| To::on_own_network(at).unwrap())
        .to_vec()
}

impl Worked {
    /// Do `step`, somebody saying yes to whatever it asks, and give what was asked and what came of it.
    async fn let_all(&self, step: Value) -> (Vec<String>, Result<Done, Stopped>) {
        let step = oath_browser::step::read(&[step]).unwrap().remove(0);
        let mut came = self.browser.step(&step).await;
        let mut asked = Vec::new();
        while asked.len() < 8 {
            came = match &came {
                Err(Stopped::Leads(to)) => {
                    asked.push(format!("go {}", to.text));
                    self.browser.go_on(to, Ok(())).await
                }
                Err(Stopped::Reaches(hosts)) => {
                    asked.push(format!("reach {}", hosts.join(",")));
                    self.browser.reach(Ok(())).await
                }
                Err(Stopped::Sends(sends)) => {
                    asked.push(format!("send {}", sends[0].address));
                    self.browser.send_on(Said::These).await
                }
                _ => break,
            };
        }
        (asked, came)
    }
}

// Each question is asked once and its yes is good, though another follows it in the same step:
// whom the agent's own pages ask, what a page of the web sends, and where one leads.
#[cfg(target_os = "linux")]
#[test]
fn a_yes_is_good_though_another_question_follows_it() {
    on_its_own_pages(|page| async move {
        page.opens("chain").await;
        let press = json!({ "do": "left_click", "element": "button \"Others\"" });
        let (asked, came) = page.let_all(press).await;
        assert_eq!(
            asked,
            ["reach one.example", "reach two.example"],
            "{came:?}"
        );
        page.told(json!({ "do": "expect", "text": "both" })).await;
    });
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        let press = json!({ "do": "left_click", "element": "button \"Twice\"" });
        let (asked, came) = page.let_all(press).await;
        let to = |path: &str| format!("send http://localhost:8130/{path}");
        assert_eq!(asked, [to("first"), to("second")], "{came:?}");
        page.told(json!({ "do": "expect", "text": "both" })).await;
    });
    let pages: Web = &[
        (
            "shop.example",
            "<!doctype html><title>Shop</title><a href=http://pay.example/>Pay</a>",
        ),
        ("pay.example/", "302 http://bank.example/confirm"),
        ("bank.example", "<!doctype html><title>Bank</title>"),
    ];
    at(
        BrowserPages::Web,
        pages,
        &["shop.example"],
        |page, _, _| async move {
            page.told(json!({ "do": "navigate", "url": "http://shop.example/" }))
                .await;
            let press = json!({ "do": "left_click", "element": "link \"Pay\"" });
            let (asked, came) = page.let_all(press).await;
            let leads = ["go http://pay.example/", "go http://bank.example/confirm"];
            assert_eq!(asked, leads, "{came:?}");
            assert_eq!(page.browser.at(), "http://bank.example/confirm");
        },
    );
}

// What a page of the web would do to a machine of its person's reaches none, in whatever way it
// tries, since its browser does not: and where it would have gone is said.
#[cfg(target_os = "linux")]
#[test]
fn no_page_of_the_web_reaches_a_machine_of_its_persons() {
    let pages: Web = &[
        (
            "evil.example",
            "<!doctype html><title>Evil</title><a href=http://nas.local/>Box</a>\
             <iframe src=http://nas.local/framed></iframe><script>\
             const post = `fetch('http://nas.local/apply', { method: 'POST', mode: 'no-cors' })`;\
             const at = post.replace('nas.local', '192.168.77.5');\
             const works = (words) => URL.createObjectURL(new Blob([words]));\
             eval(post + '.catch(() => 0)'); eval(at + '.catch(() => 0)');\
             new SharedWorker(works(post)); new Worker(works(at));\
             new WebSocket('ws://nas.local/line');\
             new Worker('data:text/javascript,' + encodeURIComponent(\
             \"new WebSocket('ws://192.168.77.5/line')\"));</script>",
        ),
        ("nas.local", "<!doctype html><title>NAS</title>the disks"),
    ];
    at(
        BrowserPages::Web,
        pages,
        &["evil.example"],
        |page, _, asked| async move {
            page.told(json!({ "do": "navigate", "url": "http://evil.example/" }))
                .await;
            page.told(json!({ "do": "wait", "seconds": 2 })).await;
            let step = json!({ "do": "left_click", "element": "link \"Box\"" });
            let step = oath_browser::step::read(&[step]).unwrap().remove(0);
            let leads = page.browser.step(&step).await;
            assert!(
                matches!(&leads, Err(Stopped::Leads(to)) if to.host == "nas.local"),
                "{leads:?}"
            );
            let asked = asked.lock().unwrap().clone();
            assert!(
                !asked
                    .iter()
                    .any(|one| one.contains("nas.local") || one.contains("192.168")),
                "{asked:?}"
            );
        },
    );
}

// The pages of a machine of its person's are whole in the browser that is for them: they send on
// within themselves, a worker several of them share is theirs, and so are their lines. No page of the
// web is opened in one, nor gone to from there unasked.
#[cfg(target_os = "linux")]
#[test]
fn a_machines_own_pages_work_and_none_of_the_web_is_beside_them() {
    let pages: Web = &[
        ("nas.local/", "302 /desk"),
        (
            "nas.local/desk",
            "<!doctype html><title>NAS</title><p>the disks are well</p>\
             <iframe src=/part></iframe><iframe src=http://evil.example/within></iframe>\
             <a href=http://shop.example/>Buy</a><script>\
             new SharedWorker(URL.createObjectURL(new Blob([`\
             fetch('http://nas.local/states', { mode: 'no-cors' })\
             .then(() => new WebSocket('ws://nas.local/live'))`])));</script>",
        ),
        ("nas.local/part", "<!doctype html><p>and quiet"),
        ("evil.example", "<!doctype html><p>evil"),
        ("shop.example", "<!doctype html><title>Shop</title>"),
    ];
    at(
        BrowserPages::Near,
        pages,
        &["nas.local"],
        |page, gateway, asked| async move {
            gateway.reach(Vec::new(), the_machine());
            let told = page
                .told(json!({ "do": "navigate", "url": "http://nas.local/" }))
                .await;
            assert!(told.contains("nas.local/desk"), "{told}");
            page.told(json!({ "do": "expect", "text": "and quiet" }))
                .await;
            page.told(json!({ "do": "wait", "seconds": 2 })).await;
            let news = page.browser.news().join("\n");
            assert!(
                news.contains("a page of evil.example within this one was left out"),
                "{news}"
            );
            assert!(!news.contains("was closed"), "{news}");
            assert!(page.browser.at().ends_with("/desk"));
            assert!(page.browser.tabs().contains("net-1"));
            let had = asked.lock().unwrap().clone();
            for theirs in ["get nas.local/states", "line nas.local/live"] {
                assert!(had.iter().any(|one| one == theirs), "{theirs}: {had:?}");
            }
            let step = json!({ "do": "left_click", "element": "link \"Buy\"" });
            let step = oath_browser::step::read(&[step]).unwrap().remove(0);
            let leads = page.browser.step(&step).await;
            assert!(
                matches!(&leads, Err(Stopped::Leads(to)) if to.host == "shop.example"),
                "{leads:?}"
            );
            let had = asked.lock().unwrap().clone();
            assert!(!had.iter().any(|one| one.contains(".example")), "{had:?}");
        },
    );
}

// A page of the web that one of the agent's own leads to, a payment's, asks this computer for
// nothing, from a worker of any kind either, and keeps no line open to it by any name of it; while
// the agent's own page keeps what lines it likes.
#[cfg(target_os = "linux")]
#[test]
fn a_page_of_the_web_beside_its_own_reaches_nothing_here() {
    let pages: Web = &[(
        "pay.example",
        "<!doctype html><title>Pay</title><script>\
         const works = (words) => URL.createObjectURL(new Blob([words]));\
         const says = (words) => 'data:text/javascript,' + encodeURIComponent(words);\
         const post = (to) => `fetch('http://localhost:8130/${to}', { method: 'POST', \
         mode: 'no-cors' })`;\
         const line = (at) => `new WebSocket('ws://${at}:8130/line')`;\
         eval(post('of-the-page') + '.catch(() => 0)');\
         new SharedWorker(works(post('of-a-shared-worker')));\
         new SharedWorker(says(post('of-a-worker-of-nobodys') + ';' + line('localhost')));\
         new Worker(says(line('localhost')));\
         for (const at of ['localhost', 'localhost.', '127.0.0.1', '[::ffff:127.0.0.1]']) {\
         eval(line(at)); }\
         const frame = (with_it) => document.documentElement.append(\
         Object.assign(document.createElement('iframe'), with_it));\
         frame({ src: 'http://localhost:8130/form' });\
         for (let at = 0; at < 3; at++) frame({ sandbox: 'allow-scripts', \
         srcdoc: '<script>' + post('of-a-box') + ';' + line('localhost') + '</scr' + 'ipt>' });\
         </script>",
    )];
    on_its_own_and(pages, |page, gateway| async move {
        gateway.reach(vec!["pay.example:80".parse().unwrap()], Vec::new());
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Line here\"" }))
            .await;
        page.told(json!({ "do": "expect", "text": "it opened" }))
            .await;
        let press = json!({ "do": "left_click", "element": "button \"Payment\"" });
        let (asked, came) = page.let_all(press).await;
        assert_eq!(asked, ["reach pay.example"], "{came:?}");
        page.told(json!({ "do": "wait", "seconds": 2 })).await;
        let news = page.browser.news().join("\n");
        assert!(
            news.contains("no page of the web is let ask this computer"),
            "{news}"
        );
        assert!(
            news.contains("keeps a line to its own host alone"),
            "{news}"
        );
        let sent = page.sent().await;
        assert!(!sent.contains("/of-"), "{sent}");
        assert_eq!(sent.matches("/line").count(), 1, "{sent}");
    });
}

// Whom the agent's own page asked of the web does not have it ask this computer, nor a machine it was
// let ask, by sending it on there.
#[cfg(target_os = "linux")]
#[test]
fn nobody_its_own_pages_ask_sends_them_on_to_a_machine_or_here() {
    let pages: Web = &[
        ("pay.example/here", "302 http://localhost:8130/sent-on"),
        ("pay.example/near", "302 http://nas.local/sent-on"),
        ("nas.local", "{}"),
    ];
    on_its_own_and(pages, |page, gateway| async move {
        gateway.reach(vec!["pay.example:80".parse().unwrap()], the_machine());
        page.opens("chain").await;
        for button in ["States", "Sent on here", "Sent on near"] {
            let press = json!({ "do": "left_click", "element": format!("button \"{button}\"") });
            page.let_all(press).await.1.unwrap();
        }
        page.told(json!({ "do": "wait", "seconds": 1 })).await;
        let news = page.browser.news().join("\n");
        for refused in [
            "a page of pay.example asked for http://localhost:8130/sent-on",
            "a page of pay.example asked nas.local for something and was not let",
        ] {
            assert!(news.contains(refused), "{refused}: {news}");
        }
    });
}

// Signed in as its person, no frame of a page's own words opens a line before they are asked.
#[cfg(target_os = "linux")]
#[test]
fn signed_in_a_frame_of_a_pages_own_words_opens_no_line_unasked() {
    on_its_own_pages(|page| async move {
        let nothing = oath_browser::keeps::Keeps::default();
        (page.browser.sign_in("localhost", &[], &nothing).await).unwrap();
        for _ in 0..3 {
            let open = json!({ "do": "navigate", "url": "localhost:8130/boxed" });
            let step = oath_browser::step::read(&[open]).unwrap().remove(0);
            let mut came = page.browser.step(&step).await;
            if came.is_ok() {
                let wait = json!({ "do": "wait", "seconds": 2 });
                let step = oath_browser::step::read(&[wait]).unwrap().remove(0);
                came = page.browser.step(&step).await;
            }
            let Err(Stopped::Sends(sends)) = came else {
                panic!("{came:?}");
            };
            assert_eq!(sends[0].kind, Kind::Line);
            let _ = page.browser.send_on(Said::No("no".into())).await;
        }
        assert!(!page.sent().await.contains("/line"));
    });
}

// A question about what a page would send names that page, and not where the steps are by then.
#[cfg(target_os = "linux")]
#[test]
fn what_a_page_would_send_is_told_of_that_page() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Later\"" }))
            .await;
        let sends = page
            .sends_by_itself(&[
                json!({ "do": "new_tab", "url": "localhost:8130/form" }),
                json!({ "do": "wait", "seconds": 20 }),
            ])
            .await;
        assert!(sends[0].page.ends_with("/chain"), "{sends:?}");
        let _ = page.browser.send_on(Said::No("no".into())).await;
    });
}

// The agent's own pages keep a line open to a machine that they were let ask, and what they were
// not let is said by its own name.
#[cfg(target_os = "linux")]
#[test]
fn its_own_pages_open_a_line_to_a_machine_they_were_let_ask() {
    let pages: Web = &[("nas.local", "{}")];
    on_its_own_and(pages, |page, gateway| async move {
        page.opens("chain").await;
        let press = json!({ "do": "left_click", "element": "button \"Live\"" });
        page.told(press.clone()).await;
        let news = page.browser.news().join("\n");
        assert!(
            news.contains("the page wanted a line to nas.local"),
            "{news}"
        );
        gateway.reach(Vec::new(), the_machine());
        let press_it = json!({ "do": "left_click", "element": "button \"States\"" });
        let (asked, came) = page.let_all(press_it).await;
        assert_eq!(asked, ["reach nas.local"], "{came:?}");
        let _ = page.browser.news();
        page.told(press).await;
        let news = page.browser.news().join("\n");
        assert!(!news.contains("a line"), "{news}");
    });
}

// What is done on a page counts for each it opened before as well: its scripts reach them.
#[cfg(target_os = "linux")]
#[test]
fn a_page_opened_before_sends_nothing_unasked_for_the_one_that_opened_it() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Help\"" }))
            .await;
        page.told(json!({ "do": "type", "element": "textbox \"Note\"", "text": "typed" }))
            .await;
        let sends = page.would_send("Through").await;
        assert!(
            sends[0].address.ends_with("/order-through-another"),
            "{sends:?}"
        );
        let _ = page.browser.send_on(Said::No("no".into())).await;
        assert!(!page.sent().await.contains("/order-through-another"));
    });
}

// A step is told what its own page met: that another tab turned to a machine nobody vouches for is no
// fault of it.
#[cfg(target_os = "linux")]
#[test]
fn a_certificate_another_tab_met_stops_no_step() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Turns\"" }))
            .await;
        page.told(json!({ "do": "new_tab", "url": "localhost:8130/form" }))
            .await;
        page.told(json!({ "do": "wait", "seconds": 6 })).await;
        assert!(page.browser.at().ends_with("/form"));
    });
}

//! What a browser does where an easy way would have been wrong: a step is done to what was meant,
//! a check says what is so, and what a page would send or ask is put to somebody, whatever becomes
//! of the page.

use oath_browser::state::Whose;
use oath_browser::work::{FileMade, Said, Stopped};
use serde_json::{Value, json};

use super::{Worked, held, on_its_own_pages, on_pages_of};

impl Worked {
    pub(super) async fn opens(&self, page: &str) {
        self.told(json!({ "do": "navigate", "url": format!("localhost:8130/{page}") }))
            .await;
    }

    /// Whether what `expected` says is so, looked at once.
    async fn is_so(&self, mut expected: Value) -> bool {
        expected["do"] = "expect".into();
        expected["within"] = 0.into();
        let came = self.steps(&[expected]).await.remove(0);
        came.unwrap().held.unwrap()
    }

    async fn text(&self) -> String {
        self.told(json!({ "do": "get_page_text" })).await
    }
}

// An element is worked by what it is called: one still to come is waited for, one of several alike
// is asked about, one called just that is meant before one whose name only holds it, and a link is
// followed whole however long.
#[cfg(target_os = "linux")]
#[test]
fn an_element_is_worked_by_what_it_is_called() {
    on_its_own_pages(|page| async move {
        page.opens("late").await;
        let done = page
            .steps(&[
                json!({ "do": "left_click", "element": "button \"Go on\"" }),
                json!({ "do": "expect", "text": "went on" }),
            ])
            .await;
        assert_eq!(done[1].as_ref().unwrap().held, Some(true), "{done:?}");

        page.opens("twins").await;
        let refused = page
            .refused(json!({ "do": "left_click", "element": "button \"Save\"" }))
            .await;
        assert!(refused.starts_with("2 are button \"Save\""), "{refused}");
        assert!(refused.matches("[ref_").count() == 2, "{refused}");
        page.told(json!({ "do": "left_click", "element": "button \"Save a copy\"" }))
            .await;
        assert!(page.is_so(json!({ "text": "copy" })).await);
        let typed = page
            .told(
                json!({ "do": "type", "element": "field \"Name\"", "text": "Ada",
                          "enter": true }),
            )
            .await;
        assert!(
            typed.ends_with("typed 3 characters; pressed Enter"),
            "{typed}"
        );
        assert!(page.is_so(json!({ "text": "entered Ada" })).await);
        let refused = page
            .refused(json!({ "do": "hover", "element": "button \"Not there\"" }))
            .await;
        assert!(
            refused.contains("nothing on the page is button"),
            "{refused}"
        );
        let told = page.told(json!({ "do": "read_page" })).await;
        assert!(told.contains("…\n"), "{told}");
        page.told(json!({ "do": "navigate", "element": "link \"The form\"" }))
            .await;
        assert!(
            page.is_so(json!({ "address": "long-end", "text": "Sign up" }))
                .await
        );
    });
}

// What a step brought up on the page that is there is told, and only that.
#[cfg(target_os = "linux")]
#[test]
fn what_comes_into_view_is_told_from_what_was_there() {
    on_its_own_pages(|page| async move {
        page.opens("menu").await;
        page.browser.glance(2_000).await.unwrap();
        assert_eq!(page.browser.appeared(2_000).await.unwrap(), None);
        page.told(json!({ "do": "left_click", "element": "button \"Delete\"" }))
            .await;
        let new = page.browser.appeared(2_000).await.unwrap().unwrap();
        assert!(new.contains("This cannot be undone."), "{new}");
        assert!(new.contains("button \"Yes, delete it\" [ref_"), "{new}");
        assert!(!new.contains("button \"Delete\""), "{new}");
        assert_eq!(page.browser.appeared(2_000).await.unwrap(), None);
    });
}

// A check says what is so: of words written in several parts, of how a thing stands and what it
// holds, of a page that was itself refused, of one whose small picture is missing, of a worker's
// requests, and of nothing at all while the page is still to come.
#[cfg(target_os = "linux")]
#[test]
fn a_check_says_what_is_so() {
    on_its_own_pages(|page| async move {
        page.opens("split").await;
        for there in ["Payment failed for Bob!", "Total: $5.00"] {
            assert!(page.is_so(json!({ "text": there })).await, "{there}");
            assert!(!page.is_so(json!({ "no_text": there })).await, "{there}");
        }
        for (element, so) in [
            ("checkbox \"Agree\"", true),
            ("checkbox \"Agree\", not checked", true),
            ("checkbox \"Agree\", checked", false),
            ("textbox \"City\" holds \"Paris\"", true),
            ("textbox \"City\" holds \"Rome\"", false),
        ] {
            assert_eq!(
                page.is_so(json!({ "element": element })).await,
                so,
                "{element}"
            );
        }

        page.opens("broken-itself").await;
        assert!(!page.is_so(json!({ "no_failed_requests": true })).await);
        page.opens("form").await;
        // Its small picture, which the browser asks for by itself, may come after.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let network = page.told(json!({ "do": "read_network" })).await;
        assert!(network.contains("favicon.ico other: 404"), "{network}");
        assert!(page.is_so(json!({ "no_failed_requests": true })).await);
        page.opens("works").await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!page.is_so(json!({ "no_failed_requests": true })).await);
        let console = page.told(json!({ "do": "read_console" })).await;
        assert!(console.contains("log: from a worker"), "{console}");

        page.opens("form").await;
        let slow = json!({ "do": "navigate", "url": "localhost:8130/slow" });
        let refused = page.refused(slow).await;
        assert!(refused.contains("has not answered"), "{refused}");
        assert!(
            !page
                .is_so(json!({ "address": "/slow", "no_errors": true }))
                .await
        );
        assert!(!page.is_so(json!({ "text": "Sign up" })).await);
    });
}

// What is pressed is what was meant or nothing is: what lies over the frame it is in is told of,
// one drawn at half its size is found where it is, and of one partly out of view the part in it is
// pressed. What the window scrolls is in view where it is.
#[cfg(target_os = "linux")]
#[test]
fn what_is_pressed_is_what_was_meant() {
    on_its_own_pages(|page| async move {
        page.opens("laid").await;
        let told = page
            .told(json!({ "do": "read_page", "filter": "all" }))
            .await;
        let pays: Vec<&str> = told
            .lines()
            .filter(|line| line.contains("button \"Pay\""))
            .map(|line| line.split("[").nth(1).unwrap().split(']').next().unwrap())
            .collect();
        assert_eq!(pays.len(), 4, "{told}");
        let (mut covered, mut paid) = (0, 0);
        for pay in pays {
            let step = json!({ "do": "left_click", "ref": pay });
            match page.steps(&[step]).await.remove(0) {
                Ok(_) => paid += 1,
                Err(Stopped::Said(why)) => {
                    assert!(why.contains("is under dialog \"Cookies\""), "{why}");
                    covered += 1;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!((covered, paid), (2, 2));
        for paid in ["Paid Half", "Paid Plain"] {
            assert!(
                page.is_so(json!({ "element": format!("button \"{paid}\"") }))
                    .await,
                "{paid}"
            );
        }
        page.told(json!({ "do": "left_click", "element": "button \"Drawer\"" }))
            .await;
        assert!(page.is_so(json!({ "element": "button \"Opened\"" })).await);

        page.opens("window").await;
        page.told(json!({ "do": "scroll", "way": "down", "amount": 14, "x": 5, "y": 5 }))
            .await;
        let told = page
            .told(json!({ "do": "read_page", "filter": "interactive" }))
            .await;
        assert!(told.contains("button \"Down here\""), "{told}");
    });
}

// A box the page puts up part way is told as what it is, with how much was done; and an option is
// taken by its words, which are all that anybody reads there.
#[cfg(target_os = "linux")]
#[test]
fn a_box_part_way_and_an_option_are_told_as_they_are() {
    on_its_own_pages(|page| async move {
        page.opens("boxes").await;
        let told = page
            .told(json!({ "do": "form_input", "element": "combobox \"Year\"", "value": "2" }))
            .await;
        assert!(told.ends_with("now holds \"2\""), "{told}");
        let told = page
            .told(json!({ "do": "type", "element": "textbox \"Name\"", "text": "Margaret" }))
            .await;
        assert!(told.contains("typed 3 of 8 characters"), "{told}");
        page.told(json!({ "do": "answer_dialog", "accept": true }))
            .await;
        let began = std::time::Instant::now();
        let told = page
            .told(json!({ "do": "form_input", "element": "combobox \"Size\"", "value": "Large" }))
            .await;
        assert!(told.contains("put up a box of its own"), "{told}");
        assert!(began.elapsed().as_secs() < 10);
        page.told(json!({ "do": "answer_dialog", "accept": true }))
            .await;
        assert!(
            page.is_so(json!({ "element": "combobox \"Size\" holds \"Large\"" }))
                .await
        );
    });
}

// A place in a picture is a place on the page, on whatever screen that is shown; a picture that is
// of more than the view tells no place; one element is pictured alone; and a telephone says that
// it is one.
#[cfg(target_os = "linux")]
#[test]
fn a_picture_is_of_the_page_by_its_own_measure() {
    let size = |png: &[u8]| {
        let at = |i: usize| u32::from_be_bytes(png[i..i + 4].try_into().unwrap());
        (at(16), at(20))
    };
    on_its_own_pages(|page| async move {
        page.opens("window").await;
        page.told(json!({ "do": "emulate", "device": {
            "width": 390, "height": 800, "scale": 3, "mobile": true, "contrast": "more" } }))
            .await;
        let mut pictures = page
            .steps(&[
                json!({ "do": "screenshot" }),
                json!({ "do": "screenshot", "whole": true }),
                json!({ "do": "screenshot", "element": "button \"Down here\"" }),
            ])
            .await
            .into_iter()
            .map(|done| done.unwrap().picture.unwrap());
        assert_eq!(size(&pictures.next().unwrap().bytes), (390, 800));
        let (wide, high) = size(&pictures.next().unwrap().bytes);
        assert!(wide >= 390 && high > 2_400, "{wide} by {high}");
        let button = pictures.next().unwrap();
        let (wide, high) = size(&button.bytes);
        assert!(wide < 390 && high < 100, "{wide} by {high}");
        assert!(
            button.of.starts_with("button \"Down here\""),
            "{}",
            button.of
        );
        let refused = page
            .refused(json!({ "do": "left_click", "x": 10, "y": 10 }))
            .await;
        assert!(refused.contains("take one of the view"), "{refused}");
        page.steps(&[json!({ "do": "screenshot" })]).await;
        page.told(json!({ "do": "left_click", "x": 10, "y": 10 }))
            .await;

        // A view larger than whoever looks sees is drawn as they see it, and a place is as they
        // tell it.
        page.browser.pictures_within(Some(1_280));
        page.opens("pay?Large").await;
        page.told(json!({ "do": "emulate", "device": { "width": 2_560, "height": 1_440 } }))
            .await;
        let shot = page.steps(&[json!({ "do": "screenshot" })]).await.remove(0);
        let picture = shot.unwrap().picture.unwrap();
        assert_eq!(size(&picture.bytes), (1_280, 720));
        assert!(picture.of.contains("2560 by 1440"), "{}", picture.of);
        page.told(json!({ "do": "left_click", "x": 56, "y": 30 }))
            .await;
        assert!(page.is_so(json!({ "text": "Paid Large" })).await);
        page.told(json!({ "do": "emulate", "device": {
            "width": 390, "height": 800, "scale": 3, "mobile": true } }))
            .await;

        page.opens("who").await;
        let who = page.text().await;
        assert!(
            who.contains("Android") && who.contains("mobile ?1"),
            "{who}"
        );
        assert!(
            who.contains("HeadlessChrome"),
            "it says a program works it: {who}"
        );
    });
}

// A listing loses nothing: what does not fit is there the next time, older lines are read again by
// their numbers, and one request is told whole.
#[cfg(target_os = "linux")]
#[test]
fn what_a_listing_leaves_out_is_read_after_it() {
    on_its_own_pages(|page| async move {
        page.opens("talks").await;
        let mut read = String::new();
        for _ in 0..10 {
            let more = page.told(json!({ "do": "read_console" })).await;
            let is_over = !more.contains(" more: read again");
            read.push_str(&more);
            if is_over {
                break;
            }
        }
        let first = read.lines().next().unwrap();
        // The browser keeps its last five hundred lines.
        assert!(read.contains("error: the last of them"), "{first}");
        assert!(read.contains("line 1499 "));
        let number: u64 = first.split(' ').next().unwrap().parse().unwrap();
        let again = page
            .told(json!({ "do": "read_console", "after": number }))
            .await;
        assert!(
            again.starts_with(&format!("{} log: line", number + 1)),
            "{again}"
        );
        let errors = page
            .told(json!({ "do": "read_console", "after": 0, "level": "error" }))
            .await;
        assert_eq!(errors.lines().count(), 1, "{errors}");
        let network = page
            .told(json!({ "do": "read_network", "after": 0, "address": "*/talks" }))
            .await;
        assert_eq!(network.lines().count(), 1, "{network}");
    });
}

// Two people's tabs share nothing a site keeps, and what is kept is forgotten when that is asked.
#[cfg(target_os = "linux")]
#[test]
fn anothers_tab_is_another_visitor_and_a_visitor_is_forgotten() {
    on_its_own_pages(|page| async move {
        page.opens("kept").await;
        page.told(json!({ "do": "left_click", "element": "button \"Sign in\"" }))
            .await;
        assert!(
            page.is_so(json!({ "text": "cookie: who=Ada; stored: who=Ada" }))
                .await
        );
        page.told(json!({ "do": "new_tab", "url": "localhost:8130/kept", "person": "Grace" }))
            .await;
        assert!(
            page.is_so(json!({ "text": "cookie: ; stored: none" }))
                .await
        );
        let tabs = page.told(json!({ "do": "list_tabs" })).await;
        assert!(tabs.contains("* tab-2 (Grace's) "), "{tabs}");
        page.told(json!({ "do": "switch_tab", "tab": "tab-1" }))
            .await;
        page.told(json!({ "do": "clear" })).await;
        page.told(json!({ "do": "navigate", "url": "reload" }))
            .await;
        assert!(
            page.is_so(json!({ "text": "cookie: ; stored: none" }))
                .await
        );
    });
}

// The agent's own pages are opened with a script, with headers and with answers in a server's place
// where that is prepared, and as they are once it is not; and each is looked over for what keeps
// people from using it.
#[cfg(target_os = "linux")]
#[test]
fn its_own_pages_are_opened_as_they_are_prepared_and_looked_over() {
    on_its_own_pages(|page| async move {
        page.opens("form").await;
        page.told(json!({ "do": "prepare", "with": {
            "script": "window.before = 'prepared'",
            "headers": { "X-Dev": "yes" },
            "answers": [{ "address": "/api/users", "status": 503, "body": [{ "name": "Ada" }],
                          "after_ms": 50 }] } }))
            .await;
        page.opens("asks").await;
        let held = page
            .steps(&[json!({ "do": "expect", "text": "prepared, 503 [{\"name\":\"Ada\"}]" })])
            .await;
        assert_eq!(held[0].as_ref().unwrap().held, Some(true), "{held:?}");
        page.opens("who").await;
        assert!(page.text().await.contains("dev yes"));
        page.told(json!({ "do": "prepare", "with": {} })).await;
        page.opens("asks").await;
        assert!(page.is_so(json!({ "text": "nothing before" })).await);

        page.opens("faulty").await;
        let told = page.told(json!({ "do": "audit" })).await;
        for found in [
            "picture with no words (grave, 1)",
            "field with no label (grave, 1)",
            "only a placeholder, \"Search\"",
            "nothing to call it by (grave, 1)",
            "faint words (grave, 1)",
            "headings skip a level",
            "no title",
            "no language",
        ] {
            assert!(told.contains(found), "{found}: {told}");
        }
    });
}

// A trace is told in words beside the file it is kept as.
#[cfg(target_os = "linux")]
#[test]
fn what_a_trace_shows_is_told_with_it() {
    on_its_own_pages(|page| async move {
        page.opens("form").await;
        page.told(json!({ "do": "record", "what": "trace" })).await;
        page.opens("form").await;
        let kept = page
            .steps(&[json!({ "do": "save", "what": "trace" })])
            .await;
        let kept = kept.into_iter().next().unwrap().unwrap();
        assert!(matches!(kept.file, Some(FileMade::Bytes { .. })));
        let about = kept.about.unwrap();
        assert!(
            about.contains("(FCP)") && about.contains("asked for "),
            "{about}"
        );
        let heap = page.steps(&[json!({ "do": "save", "what": "heap" })]).await;
        let about = heap.into_iter().next().unwrap().unwrap().about.unwrap();
        assert!(about.contains("the page holds "), "{about}");
    });
}

// The agent's own pages ask nobody else for anything until somebody lets them, those they ask at
// one time asked about together, and one that was refused is told as a rule and not a fault.
#[cfg(target_os = "linux")]
#[test]
fn its_own_pages_ask_others_only_once_somebody_lets_them() {
    on_its_own_pages(|page| async move {
        let opens = json!({ "do": "navigate", "url": "localhost:8130/outside" });
        let step = oath_browser::step::read(&[opens]).unwrap().remove(0);
        let Err(Stopped::Reaches(mut hosts)) = page.browser.step(&step).await else {
            panic!("somebody is asked first")
        };
        hosts.sort();
        assert_eq!(hosts, ["cdn.example", "pictures.example"]);
        let _ = page.browser.news();
        let came = page
            .browser
            .reach(Err("they said no".into()))
            .await
            .unwrap();
        assert!(came.told.contains("Outside"), "{}", came.told);
        let news = page.browser.news().join("\n");
        assert!(
            news.contains("is a rule and no fault of the network: they said no"),
            "{news}"
        );
        assert!(page.is_so(json!({ "text": "here" })).await);
        // They are not asked about again, and a link that leads to another is.
        page.browser.step(&step).await.unwrap();
        let away = json!({ "do": "left_click", "element": "link \"Away\"" });
        let step = oath_browser::step::read(&[away]).unwrap().remove(0);
        assert_eq!(
            page.browser.step(&step).await,
            Err(Stopped::Reaches(vec!["away.example".into()]))
        );
        let stayed = page.browser.reach(Err("they said no".into())).await;
        assert!(
            matches!(&stayed, Err(Stopped::Said(why)) if why.contains("stayed where it was")),
            "{stayed:?}"
        );
    });
}

// A server of the agent's own is opened by the certificate it made itself, and by the name and the
// password it is opened with, which no page of the web is.
#[cfg(target_os = "linux")]
#[test]
fn its_own_server_is_trusted_and_signed_in_to() {
    on_its_own_pages(|page| async move {
        let secure = "https://localhost:8131/form";
        page.told(json!({ "do": "navigate", "url": secure })).await;
        assert!(
            page.is_so(json!({ "text": "Sign up", "address": secure }))
                .await
        );
        page.steps(&[json!({ "do": "navigate", "url": "localhost:8130/basic" })])
            .await;
        let news = page.browser.news().join("\n");
        assert!(
            news.contains("asks for a name and a password: open it as"),
            "{news}"
        );
        page.told(json!({ "do": "navigate", "url": "http://ada:secret@localhost:8130/basic" }))
            .await;
        assert!(page.is_so(json!({ "text": "let in" })).await);
    });
    on_pages_of(Whose::Web, |page| async move {
        let step = json!({ "do": "navigate", "url": "https://localhost:8131/form" });
        let came = page.steps(&[step]).await.remove(0);
        let untrusted = Stopped::Untrusted {
            host: "localhost:8131".into(),
            why: "ERR_CERT_AUTHORITY_INVALID".into(),
        };
        assert_eq!(came, Err(untrusted));
        page.browser.trust("localhost:8131");
        page.told(json!({ "do": "navigate", "url": "https://localhost:8131/form" }))
            .await;
        // The name and the password of a server on the web are its person's to give.
        page.steps(&[json!({ "do": "navigate", "url": "localhost:8130/basic" })])
            .await;
        let refused = page.refused(json!({ "do": "read_page" })).await;
        assert!(
            refused.contains("your person's to give and never yours"),
            "{refused}"
        );
        page.told(json!({ "do": "answer_dialog", "accept": false }))
            .await;
    });
}

// Where nobody is signed in a page that is read reports what it likes to whom it likes; once
// something is done on it, what it would change at its site, or tells anybody it had not told
// before, is put to somebody first, with what it says.
#[cfg(target_os = "linux")]
#[test]
fn on_the_web_what_is_done_there_is_asked_about_and_what_a_page_reports_is_not() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("acts").await;
        assert_eq!(page.sent().await, "/telemetry");
        page.opens("acts").await;
        page.told(json!({ "do": "left_click", "element": "button \"Look\"" }))
            .await;
        assert!(page.is_so(json!({ "text": "pressed" })).await);
        let buys = page.would_send("Buy").await;
        assert_eq!(buys.len(), 1, "{buys:?}");
        assert_eq!(buys[0].address, "http://localhost:8130/order");
        assert_eq!(
            held(&buys[0]),
            ["item=shoes", "size=42", "note=gift wrapped"]
        );
        let refused = page.browser.send_on(Said::No("they said no".into())).await;
        assert!(matches!(refused, Err(Stopped::Said(why)) if why.contains("not sent")));
        let pays = page.would_send("Pay").await;
        assert_eq!(pays[0].address, "http://pay.localhost:8130/charge");
        page.browser.send_on(Said::Every).await.unwrap();
        let sent = page.sent().await;
        assert_eq!(sent.matches("/charge").count(), 1, "{sent}");
        assert!(!sent.contains("/order"), "{sent}");
    });
}

// What is held for somebody to be asked about is sent by nobody once its tab closed by itself, though
// the page meant it to outlast it.
#[cfg(target_os = "linux")]
#[test]
fn what_is_held_is_not_sent_as_its_tab_goes() {
    on_pages_of(Whose::Web, |page| async move {
        // A page closes a tab that a page opened, and no other.
        page.opens("acts").await;
        page.told(json!({ "do": "left_click", "element": "button \"Another\"" }))
            .await;
        page.told(json!({ "do": "switch_tab", "tab": "web-2" }))
            .await;
        page.told(json!({ "do": "left_click", "element": "button \"Then closes\"" }))
            .await;
        for _ in 0..200 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !page.browser.tabs().contains("web-2") {
                break;
            }
        }
        assert!(!page.browser.tabs().contains("web-2"));
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let sent = page.sent().await;
        assert!(!sent.contains("/after"), "{sent}");
    });
}

// Where a password or a card is filled in is seen though the page shows it to no script of its own.
#[cfg(target_os = "linux")]
#[test]
fn a_password_beneath_a_closed_component_is_seen() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("acts").await;
        page.told(json!({ "do": "left_click", "element": "button \"Look\"" }))
            .await;
        let buys = page.would_send("Buy").await;
        assert!(!buys[0].guarded, "{buys:?}");
        let _ = page.browser.send_on(Said::No("no".into())).await;
        page.opens("closed").await;
        let pays = page.would_send("Pay").await;
        assert!(pays[0].guarded, "{pays:?}");
        let _ = page.browser.send_on(Said::No("no".into())).await;
    });
}

// A page that goes elsewhere by itself while it is waited for or looked at is somebody's to say of
// then, not once the wait is over.
#[cfg(target_os = "linux")]
#[test]
fn a_page_that_leaves_as_it_is_waited_for_is_told_of_at_once() {
    on_pages_of(Whose::Web, |page| async move {
        for waits in [
            json!({ "do": "wait", "seconds": 20 }),
            json!({ "do": "expect", "text": "never there", "within": 20 }),
        ] {
            page.opens("departs").await;
            let began = std::time::Instant::now();
            let came = page.steps(&[waits]).await.remove(0);
            assert!(
                matches!(&came, Err(Stopped::Said(why)) if why.contains("nobody said yes to 127.0.0.1")),
                "{came:?}"
            );
            assert!(began.elapsed() < std::time::Duration::from_secs(10));
        }
    });
}

// What a page left running before somebody signed in on it does nothing there as them.
#[cfg(target_os = "linux")]
#[test]
fn a_script_left_running_is_ended_as_its_person_is_signed_in() {
    on_pages_of(Whose::Web, |page| async move {
        let ticks = async || page.sent().await.matches("/tick").count();
        page.opens("busy").await;
        page.browser.take().await;
        tokio::time::sleep(std::time::Duration::from_millis(1_000)).await;
        page.hand(oath_browser::work::ByHand::Words("ada".into()))
            .await;
        let _ = page.browser.give_back();
        page.browser.hold_from_here("localhost", &[]).await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let before = ticks().await;
        assert!(before > 2, "{before}");
        tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
        assert_eq!(ticks().await, before);
    });
}

// Whichever way a page sends what was done on it, it does not go unasked: reported on the way,
// once its address changed, or by a page it opened for that.
#[cfg(target_os = "linux")]
#[test]
fn what_was_done_on_a_page_is_sent_unasked_in_no_other_way() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("ways").await;
        page.told(json!({ "do": "left_click", "element": "button \"Report\"" }))
            .await;
        let news = page.browser.news().join("\n");
        assert!(
            news.contains("reports to localhost:8130 by itself is not sent"),
            "{news}"
        );

        page.told(json!({ "do": "left_click", "element": "button \"Hash\"" }))
            .await;
        let later = page
            .sends_by_itself(&[json!({ "do": "wait", "seconds": 20 })])
            .await;
        assert!(later[0].address.ends_with("/order-later"), "{later:?}");
        let _ = page.browser.send_on(Said::No("no".into())).await;

        let another = page.would_send("In another").await;
        assert!(
            another[0].address.ends_with("/order-in-another"),
            "{another:?}"
        );
        let _ = page.browser.send_on(Said::No("no".into())).await;
        let sent = page.sent().await;
        assert!(!sent.contains("/order"), "{sent}");
    });
}

// A yes is to the address that was asked about, whatever the page would go to by then.
#[cfg(target_os = "linux")]
#[test]
fn a_yes_to_one_address_lets_no_other() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("departs").await;
        let waits = json!({ "do": "wait", "seconds": 20 });
        let step = oath_browser::step::read(&[waits]).unwrap().remove(0);
        let leads = page.browser.step(&step).await;
        assert!(matches!(leads, Err(Stopped::Leads(_))), "{leads:?}");
        let other = oath_browser::address::read("https://b.example/").unwrap();
        let came = page.browser.go_on(&other, Ok(())).await;
        assert!(
            matches!(&came, Err(Stopped::Said(why)) if why.contains("nobody was asked about")),
            "{came:?}"
        );
        let at = page.browser.at();
        assert!(at.ends_with("/departs"), "{at}");
    });
}

// A machine that made its own certificate is asked about whichever way it is come to.
#[cfg(target_os = "linux")]
#[test]
fn a_press_that_leads_to_an_untrusted_machine_says_so() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("ways").await;
        let press = json!({ "do": "left_click", "element": "link \"Secure\"" });
        let came = page.steps(&[press]).await.remove(0);
        assert!(
            matches!(&came, Err(Stopped::Untrusted { host, .. }) if host == "localhost:8131"),
            "{came:?}"
        );
    });
}

// Signed in, no address is told with the sign-in in it; and what is filled in on a page is seen
// when that page sends, though steps are done on another by then.
#[cfg(target_os = "linux")]
#[test]
fn signed_in_an_address_tells_no_token_and_a_card_in_another_tab_is_seen() {
    on_its_own_pages(|page| async move {
        let nothing = oath_browser::keeps::Keeps::default();
        (page.browser.sign_in("localhost", &[], &nothing).await).unwrap();
        page.opens("ways#access_token=b7f3c9d1e5a24c68").await;
        assert!(
            !page.browser.is_at().contains("b7f3"),
            "{}",
            page.browser.is_at()
        );
        assert!(page.browser.at().contains("b7f3"));
        page.told(json!({ "do": "type", "element": "textbox \"Card\"", "text": "4111" }))
            .await;
        page.told(json!({ "do": "left_click", "element": "button \"Soon\"" }))
            .await;
        let later = page
            .sends_by_itself(&[
                json!({ "do": "new_tab", "url": "localhost:8130/form" }),
                json!({ "do": "wait", "seconds": 20 }),
            ])
            .await;
        assert!(later[0].guarded, "{later:?}");
        let _ = page.browser.send_on(Said::No("no".into())).await;
    });
}

// A name and a password given to a server in the browser's own box are a person's sign-in there.
#[cfg(target_os = "linux")]
#[test]
fn a_password_given_in_the_browsers_own_box_is_theirs() {
    on_pages_of(Whose::Web, |page| async move {
        page.told(json!({ "do": "new_tab" })).await;
        page.steps(&[json!({ "do": "navigate", "url": "localhost:8130/basic" })])
            .await;
        page.browser.take().await;
        page.hand(oath_browser::work::ByHand::Answer {
            accept: true,
            words: Some("ada".into()),
            password: Some("secret".into()),
        })
        .await;
        page.seen(0, |seen| {
            seen.tabs.iter().any(|tab| tab.1.contains("/basic"))
        })
        .await;
        assert_eq!(page.browser.give_back().typed_at, ["localhost"]);
        assert!(page.text().await.contains("let in"));
    });
}

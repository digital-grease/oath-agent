//! What a page would send as it is left: it is left once somebody said of what waits, so that a yes is
//! to what can still be sent, and what it sends on its way out is not, and is told of.

use super::*;

impl Worked {
    /// Have the page that is there hold what it sends by itself, and give what told of it.
    async fn holds_one(&self) -> String {
        self.opens("chain").await;
        self.told(json!({ "do": "left_click", "element": "button \"Later\"" }))
            .await;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let news = self.browser.news().join("\n");
            if news.contains("/order-later") {
                return news;
            }
        }
        panic!("it sends something");
    }
}

// Its agent going elsewhere leaves what the page would send by itself to be said of first, however
// long the other page takes: a yes sends it, and either way the step goes on to where it was going.
#[cfg(target_os = "linux")]
#[test]
fn a_page_is_left_once_what_it_would_send_was_said_of() {
    on_pages_of(Whose::Web, |page| async move {
        for (to, title) in [("slowly", "Slowly"), ("form", "Sign up")] {
            for (said, how) in [
                (Said::These, "/order-later: sent"),
                (
                    Said::No("not that".into()),
                    "/order-later: not sent: not that",
                ),
            ] {
                let was_sent = matches!(said, Said::These);
                let before = page.sent().await.matches("/order-later").count();
                let news = page.holds_one().await;
                assert!(news.contains("asked about with the next step"), "{news}");
                let goes = json!({ "do": "navigate", "url": format!("localhost:8130/{to}") });
                let asks = page.sends_by_itself(&[goes]).await;
                assert!(asks[0].page.ends_with("/chain"), "{asks:?}");
                // Whoever is asked takes their time.
                tokio::time::sleep(Duration::from_millis(3_000)).await;
                assert!(page.browser.at().ends_with("/chain"));
                let done = page.browser.send_on(said).await.unwrap();
                assert!(done.told.contains(how), "{}", done.told);
                assert!(done.told.contains(title), "{}", done.told);
                assert!(page.browser.at().ends_with(to), "{}", page.browser.at());
                let after = page.sent().await.matches("/order-later").count();
                assert_eq!(after - before, usize::from(was_sent));
            }
        }
    });
}

// A press that sends something and moves on is asked about while it can still be sent.
#[cfg(target_os = "linux")]
#[test]
fn a_press_that_sends_and_goes_on_is_said_of_before_it_goes() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        let sends = page.would_send("Orders and goes").await;
        assert!(sends[0].address.ends_with("/order-and-goes"), "{sends:?}");
        tokio::time::sleep(Duration::from_millis(3_000)).await;
        assert!(page.browser.at().ends_with("/chain"));
        page.browser.send_on(Said::These).await.unwrap();
        assert!(page.browser.at().ends_with("/slowly"));
        assert!(page.sent().await.contains("/order-and-goes"));
    });
}

// What a page sends once it is on its way out is sent by nobody and asked about by nobody, since no
// answer could come in time; and that is told.
#[cfg(target_os = "linux")]
#[test]
fn what_a_page_sends_on_its_way_out_is_not_sent_and_is_told_of() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Goes and orders\"" }))
            .await;
        assert!(page.browser.at().ends_with("/slowly"));
        let news = page.browser.news().join("\n");
        assert!(
            news.contains("/order-as-it-goes as it was left, and it was not"),
            "{news}"
        );
        assert!(!page.sent().await.contains("/order-as-it-goes"));
    });
}

// An address that gives a file leaves no page, and what the page sends after is asked about.
#[cfg(target_os = "linux")]
#[test]
fn a_page_that_gave_a_file_is_not_left() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        let sends = page
            .sends_by_itself(&[
                json!({ "do": "left_click", "element": "button \"Takes a file\"" }),
                json!({ "do": "wait", "seconds": 20 }),
            ])
            .await;
        assert!(
            sends[0].address.ends_with("/order-after-a-file"),
            "{sends:?}"
        );
        let _ = page.browser.send_on(Said::No("no".into())).await;
        assert!(page.browser.at().ends_with("/chain"));
    });
}

// A tab is closed once what its page would send was said of.
#[cfg(target_os = "linux")]
#[test]
fn a_tab_is_closed_once_what_it_would_send_was_said_of() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("form").await;
        for (said, sent) in [(Said::No("no".into()), false), (Said::These, true)] {
            page.told(json!({ "do": "new_tab" })).await;
            page.holds_one().await;
            let sends = page.sends_by_itself(&[json!({ "do": "close_tab" })]).await;
            assert!(sends[0].page.ends_with("/chain"), "{sends:?}");
            let done = page.browser.send_on(said).await.unwrap();
            assert!(done.told.contains("is closed"), "{}", done.told);
            assert!(page.browser.at().ends_with("/form") || sent);
            assert_eq!(page.sent().await.contains("/order-later"), sent);
            page.opens("form").await;
        }
    });
}

// A page of the agent's own that would ask somebody else is left once that was said of too: a yes
// is kept, and not asked for again by the next.
#[cfg(target_os = "linux")]
#[test]
fn an_own_page_is_left_once_whom_it_would_ask_was_said_of() {
    on_pages_of(Whose::Own, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Asks later\"" }))
            .await;
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        let step = json!({ "do": "navigate", "url": "localhost:8130/slowly" });
        let step = oath_browser::step::read(&[step]).unwrap().remove(0);
        let came = page.browser.step(&step).await;
        assert!(
            matches!(&came, Err(Stopped::Reaches(hosts)) if hosts == &["one.example"]),
            "{came:?}"
        );
        tokio::time::sleep(Duration::from_millis(3_000)).await;
        page.browser.reach(Err("no".into())).await.unwrap();
        assert!(page.browser.at().ends_with("/slowly"));
    });
}

// A page that sends something and leaves by itself, no step being done, stays until the next step,
// which has it said of and goes on where the page went.
#[cfg(target_os = "linux")]
#[test]
fn a_page_that_leaves_by_itself_stays_until_what_it_would_send_was_said_of() {
    on_pages_of(Whose::Web, |page| async move {
        for (said, sent) in [(Said::No("no".into()), false), (Said::These, true)] {
            page.opens("chain").await;
            page.told(json!({ "do": "left_click", "element": "button \"Leaves later\"" }))
                .await;
            tokio::time::sleep(Duration::from_millis(8_000)).await;
            assert!(page.browser.at().ends_with("/chain"));
            // What reads the page reads the one it went on to; what would be pressed there is not.
            for (step, came) in [
                (json!({ "do": "get_page_text" }), "it came"),
                (
                    json!({ "do": "left_click", "element": "button \"Twice\"" }),
                    "the step was not done",
                ),
            ] {
                if came != "it came" {
                    page.opens("chain").await;
                    let later = json!({ "do": "left_click", "element": "button \"Leaves later\"" });
                    page.told(later).await;
                    tokio::time::sleep(Duration::from_millis(8_000)).await;
                }
                let asks = page.sends_by_itself(&[step]).await;
                assert!(asks[0].address.ends_with("/order-and-leaves"), "{asks:?}");
                let told = match page.browser.send_on(said.clone()).await {
                    Ok(done) => done.told,
                    Err(Stopped::Said(why)) => why,
                    other => panic!("{other:?}"),
                };
                assert!(told.contains(came), "{told}");
                assert!(page.browser.at().ends_with("/slowly"));
            }
            assert_eq!(page.sent().await.contains("/order-and-leaves"), sent);
        }
    });
}

// A form nobody said anything of is not sent once its page is told to go elsewhere, and is asked
// about no more.
#[cfg(target_os = "linux")]
#[test]
fn a_page_told_to_go_elsewhere_sends_no_form_it_waited_with() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        let sends = page.would_send("By form").await;
        assert!(sends[0].address.ends_with("/order-by-form"), "{sends:?}");
        // Whoever was asked said nothing, and the next step is another.
        page.opens("form").await;
        assert!(page.browser.at().ends_with("/form"));
        assert!(!page.sent().await.contains("/order-by-form"));
    });
}

// What a page is left by goes once all else it sends was answered; and where the work is stopped
// before that it is not sent, and holds up nothing.
#[cfg(target_os = "linux")]
#[test]
fn a_form_goes_last_and_not_at_all_once_it_is_stopped() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        let sends = page.would_send("By form and more").await;
        assert_eq!(sends.len(), 2, "{sends:?}");
        let on = page.browser.send_on(Said::These);
        let stopped = tokio::time::timeout(Duration::from_millis(700), on).await;
        assert!(stopped.is_err(), "{stopped:?}");
        page.opens("form").await;
        assert!(page.browser.at().ends_with("/form"));
        assert_eq!(page.sent().await, "/order-slowly");

        page.opens("chain").await;
        page.would_send("By form and more").await;
        page.browser.send_on(Said::These).await.unwrap();
        assert!(page.browser.at().ends_with("/order-by-form"));
        let sent = page.sent().await;
        assert_eq!(sent, "/order-by-form /order-slowly /order-slowly");
    });
}

// A step whose question nobody answered leaves its page where it was: the next step has it asked
// again, and goes where it says itself.
#[cfg(target_os = "linux")]
#[test]
fn a_page_whose_question_nobody_answered_is_asked_about_again() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.would_send("Orders and goes").await;
        let goes = json!({ "do": "navigate", "url": "localhost:8130/form" });
        let asks = page.sends_by_itself(&[goes]).await;
        assert!(asks[0].address.ends_with("/order-and-goes"), "{asks:?}");
        page.browser.send_on(Said::These).await.unwrap();
        assert!(
            page.browser.at().ends_with("/form"),
            "{}",
            page.browser.at()
        );
        assert!(page.sent().await.contains("/order-and-goes"));
    });
}

// A person who takes it over is held up by nothing their agent left to be said of.
#[cfg(target_os = "linux")]
#[test]
fn a_person_who_takes_it_over_goes_where_they_like() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.would_send("Orders and goes").await;
        page.browser.take().await;
        page.seen(0, |seen| {
            seen.tabs.iter().any(|tab| tab.1.contains("/slowly"))
        })
        .await;
        page.browser.give_back();
        assert!(!page.sent().await.contains("/order-and-goes"));
    });
}

// A person who stops the work as they are asked has answered nothing: what waited is not sent, its
// page stays, and whom a page of the agent's own would ask is asked about again.
#[cfg(target_os = "linux")]
#[test]
fn a_stop_is_no_answer() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.would_send("Orders and goes").await;
        page.browser.is_stopped();
        tokio::time::sleep(Duration::from_millis(3_000)).await;
        let news = page.browser.news().join("\n");
        assert!(news.contains("/order-and-goes: not sent, since"), "{news}");
        assert!(page.browser.at().ends_with("/chain"));
        page.opens("form").await;
        assert!(!page.sent().await.contains("/order-and-goes"));
    });
    on_pages_of(Whose::Own, |page| async move {
        page.opens("chain").await;
        let asks = json!({ "do": "left_click", "element": "button \"Others\"" });
        let step = oath_browser::step::read(&[asks]).unwrap().remove(0);
        for _ in 0..2 {
            let came = page.browser.step(&step).await;
            assert!(
                matches!(&came, Err(Stopped::Reaches(hosts)) if hosts.contains(&"one.example".into())),
                "{came:?}"
            );
            page.browser.is_stopped();
        }
    });
}

// What a page sends as it begins to be left is asked about, and what it sends in the moment it goes
// is not sent, by itself or by the name of the page that comes after it.
#[cfg(target_os = "linux")]
#[test]
fn what_a_page_sends_in_the_moment_it_goes_is_not_sent_and_is_told_of() {
    on_pages_of(Whose::Web, |page| async move {
        for to in ["form", "slowly"] {
            page.opens("chain").await;
            page.told(json!({ "do": "left_click", "element": "button \"Sends at the end\"" }))
                .await;
            let goes = json!({ "do": "navigate", "url": format!("localhost:8130/{to}") });
            let asks = page.sends_by_itself(&[goes]).await;
            assert_eq!(asks.len(), 1, "{asks:?}");
            assert!(
                asks[0].address.ends_with("/order-at-beforeunload"),
                "{asks:?}"
            );
            page.browser.send_on(Said::These).await.unwrap();
            assert!(page.browser.at().ends_with(to));
            let news = page.browser.news().join("\n");
            assert!(news.contains("/order-at-pagehide as it was left"), "{news}");
        }
        let sent = page.sent().await;
        assert_eq!(sent.matches("/order-at-beforeunload").count(), 2, "{sent}");
        assert!(!sent.contains("/order-at-pagehide"), "{sent}");
    });
}

// What such a page sends once it was let is on its way before the page goes, as on the web.
#[cfg(target_os = "linux")]
#[test]
fn an_own_page_that_asks_and_goes_on_has_asked_by_then() {
    let (at, asked) = apart::serves(&[("pay.example", "{}")]);
    let lab = Lab::of_the_web(apart::NAMES, at);
    on_pages_in(&lab, Whose::Own, |page, gateway| async move {
        gateway.reach(vec!["pay.example:80".parse().unwrap()], Vec::new());
        page.opens("chain").await;
        let step = json!({ "do": "left_click", "element": "button \"Asks and goes\"" });
        let step = oath_browser::step::read(&[step]).unwrap().remove(0);
        let came = page.browser.step(&step).await;
        assert!(matches!(came, Err(Stopped::Reaches(_))), "{came:?}");
        assert!(page.browser.at().ends_with("/chain"));
        page.browser.reach(Ok(())).await.unwrap();
        assert!(page.browser.at().ends_with("/form"));
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked, ["post pay.example/slow"]);
    });
}

// Whoever says no is not asked again and again by a page that goes on sending: it is left, and its
// tab closed, all the same.
#[cfg(target_os = "linux")]
#[test]
fn a_page_that_goes_on_sending_has_its_person_asked_once() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("form").await;
        for step in [
            json!({ "do": "navigate", "url": "localhost:8130/slowly" }),
            json!({ "do": "close_tab" }),
        ] {
            page.told(json!({ "do": "new_tab" })).await;
            page.opens("chain").await;
            let on = json!({ "do": "left_click", "element": "button \"On and on\"" });
            if page.steps(&[on]).await.remove(0).is_err() {
                let _ = page.browser.send_on(Said::No("no".into())).await;
            }
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            page.sends_by_itself(std::slice::from_ref(&step)).await;
            tokio::time::sleep(Duration::from_millis(3_000)).await;
            let done = page.browser.send_on(Said::No("no".into())).await.unwrap();
            assert!(done.told.contains("not sent: no"), "{}", done.told);
            assert!(!page.browser.at().ends_with("/chain"));
        }
        assert!(!page.sent().await.contains("/order-on-and-on"));
    });
}

// Nor by pages that each send something and go on to the next: the second no is the last.
#[cfg(target_os = "linux")]
#[test]
fn pages_that_send_and_go_on_have_their_person_asked_twice_at_most() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.would_send("Round").await;
        let again = page.browser.send_on(Said::No("no".into())).await;
        assert!(matches!(again, Err(Stopped::Sends(_))), "{again:?}");
        let done = page.browser.send_on(Said::No("no".into())).await.unwrap();
        assert!(done.told.contains("/round"), "{}", done.told);
        page.opens("form").await;
        assert!(!page.sent().await.contains("/order-round"));
    });
}

// A page that goes by itself, no step being done, to where it was not let has nobody asked whether it
// may, though what it would send was asked about first.
#[cfg(target_os = "linux")]
#[test]
fn a_page_that_went_by_itself_has_nobody_asked_where_to() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Away later\"" }))
            .await;
        tokio::time::sleep(Duration::from_millis(6_000)).await;
        let _ = page.browser.news();
        let reads = json!({ "do": "get_page_text" });
        let asks = page.sends_by_itself(&[reads]).await;
        assert!(asks[0].address.ends_with("/order-and-away"), "{asks:?}");
        let done = page.browser.send_on(Said::These).await;
        assert!(done.is_ok(), "{done:?}");
        assert!(page.browser.at().ends_with("/chain"));
        let news = page.browser.news().join("\n");
        assert!(news.contains("by itself, and was stopped"), "{news}");
    });
}

// Nor is a form asked about that a page on its way out sends into a frame of it, nor what it sends in
// the moment it goes to another site, which comes once that is there.
#[cfg(target_os = "linux")]
#[test]
fn nothing_a_page_sends_as_it_goes_is_asked_about_by_another_way() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Goes and frames\"" }))
            .await;
        assert!(page.browser.at().ends_with("/slowly"));
        let news = page.browser.news().join("\n");
        assert!(news.contains("/order-in-a-frame as it was left"), "{news}");

        page.browser.allow("pay.localhost");
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Sends at the end\"" }))
            .await;
        let goes = json!({ "do": "navigate", "url": "pay.localhost:8130/form" });
        let asks = page.sends_by_itself(&[goes]).await;
        assert!(
            asks[0].address.ends_with("/order-at-beforeunload"),
            "{asks:?}"
        );
        let done = page.browser.send_on(Said::These).await;
        assert!(done.is_ok(), "{done:?}");
        let news = page.browser.news().join("\n");
        assert!(news.contains("/order-at-pagehide as it was left"), "{news}");
        let sent = page.sent().await;
        assert!(!sent.contains("/order-at-pagehide"), "{sent}");
        assert!(!sent.contains("/order-in-a-frame"), "{sent}");
    });
}

// An address that answers with nothing leaves no page either.
#[cfg(target_os = "linux")]
#[test]
fn a_page_that_went_nowhere_is_not_left() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        for to in ["nothing-new", "given.bin"] {
            let goes = json!({ "do": "navigate", "url": format!("localhost:8130/{to}") });
            let _ = page.steps(&[goes]).await;
            assert!(page.browser.at().ends_with("/chain"));
            let sends = page.would_send("Twice").await;
            assert!(sends[0].address.ends_with("/first"), "{sends:?}");
            let _ = page.browser.send_on(Said::No("no".into())).await;
        }
    });
}

// A tab a script of the agent's ran in is emptied before it goes elsewhere, once what its page would
// send was said of.
#[cfg(target_os = "linux")]
#[test]
fn a_page_a_script_ran_in_is_emptied_once_what_it_would_send_was_said_of() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        let code = "setTimeout(() => post('/order-by-script'), 3000); 1";
        page.told(json!({ "do": "javascript_exec", "code": code }))
            .await;
        tokio::time::sleep(Duration::from_millis(4_500)).await;
        let asks = page.browser.leave_the_script().await;
        assert!(matches!(asks, Err(Stopped::Sends(_))), "{asks:?}");
        page.browser.send_on(Said::These).await.unwrap();
        page.browser.leave_the_script().await.unwrap();
        assert_eq!(page.browser.at(), "about:blank");
        page.browser
            .step(
                &oath_browser::step::read(&[
                    json!({ "do": "navigate", "url": "localhost:8130/form" }),
                ])
                .unwrap()[0],
            )
            .await
            .unwrap();
        assert!(page.sent().await.contains("/order-by-script"));
    });
}

// Once its person signed in on it each page is opened anew, whatever it would send as it goes.
#[cfg(target_os = "linux")]
#[test]
fn a_page_its_person_signed_in_on_is_opened_anew_whatever_it_would_send() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        for step in [
            json!({ "do": "left_click", "element": "button \"Sends at the end\"" }),
            json!({ "do": "type", "element": "textbox \"Note\"", "text": "before" }),
        ] {
            page.told(step).await;
        }
        page.browser.take().await;
        page.browser.give_back();
        page.browser.hold_from_here("localhost", &[]).await;
        let read = page.told(json!({ "do": "read_page" })).await;
        assert!(read.contains("Note") && !read.contains("before"), "{read}");
        assert!(!page.sent().await.contains("/order-at"));
    });
}

// Words are written whole though the page sends something at the first letter, and Enter is pressed
// after them: whatever is said of that, and with few questions.
#[cfg(target_os = "linux")]
#[test]
fn what_is_typed_is_typed_whole_though_the_page_sends_as_it_is() {
    on_pages_of(Whose::Web, |page| async move {
        for (said, most) in [(Said::These, 2), (Said::No("no".into()), 1)] {
            page.opens("search").await;
            let step = json!({ "do": "type", "element": "textbox \"Search\"",
                               "text": "wireless keyboard", "enter": true });
            let step = oath_browser::step::read(&[step]).unwrap().remove(0);
            let mut came = page.browser.step(&step).await;
            let mut asked = 0;
            while matches!(came, Err(Stopped::Sends(_))) {
                asked += 1;
                came = page.browser.send_on(said.clone()).await;
            }
            let done = came.unwrap();
            assert!((1..=most).contains(&asked), "{asked}: {}", done.told);
            let shows = page.told(json!({ "do": "get_page_text" })).await;
            assert!(shows.contains("looked for wireless keyboard"), "{shows}");
        }
    });
}

// A press that was waiting for what it is to press is not said to be done where its page went before.
#[cfg(target_os = "linux")]
#[test]
fn a_press_its_page_left_before_is_not_said_to_be_done() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "left_click", "element": "button \"Leaves later\"" }))
            .await;
        let press = json!({ "do": "left_click", "element": "button \"Not there yet\"" });
        let step = oath_browser::step::read(&[press]).unwrap().remove(0);
        let mut came = page.browser.step(&step).await;
        // Where the machine is slow it had given up waiting for it by then.
        for _ in 0..20 {
            if matches!(came, Err(Stopped::Sends(_))) {
                break;
            }
            came = page.browser.step(&step).await;
        }
        assert!(matches!(came, Err(Stopped::Sends(_))), "{came:?}");
        let done = page.browser.send_on(Said::These).await;
        assert!(
            matches!(&done, Err(Stopped::Said(why))
                if why.contains("/order-and-leaves: sent") && why.contains("the step was not done")),
            "{done:?}"
        );
        assert!(page.browser.at().ends_with("/slowly"));
    });
}

// A page that tries again what somebody said no to has them asked no more in that step.
#[cfg(target_os = "linux")]
#[test]
fn a_no_is_to_the_same_again() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.would_send("Tries again").await;
        let no = page.browser.send_on(Said::No("no".into())).await;
        assert!(
            matches!(&no, Err(Stopped::Said(why)) if why.contains("not sent: no")),
            "{no:?}"
        );
        let goes = json!({ "do": "navigate", "url": "localhost:8130/form" });
        page.sends_by_itself(&[goes]).await;
        let done = page.browser.send_on(Said::No("no".into())).await;
        assert!(done.is_ok(), "{done:?}");
        assert!(page.browser.at().ends_with("/form"));
        assert!(!page.sent().await.contains("/order-again"));
    });
}

// Where a link leads on a page that waits to be left is asked for once that was said of.
#[cfg(target_os = "linux")]
#[test]
fn a_link_of_a_page_about_to_be_left_has_what_waits_asked_about() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("ways").await;
        let link = page.found("Secure").await;
        page.told(json!({ "do": "javascript_exec",
                          "code": "setTimeout(() => { post('/order-and-goes'); location.href = '/slowly' }, 3000); 1" }))
            .await;
        tokio::time::sleep(Duration::from_millis(5_000)).await;
        let leads = page.browser.leads_to(&link).await;
        assert!(matches!(leads, Err(Stopped::Sends(_))), "{leads:?}");
        page.browser.send_on(Said::These).await.unwrap();
        assert!(page.browser.at().ends_with("/slowly"));
        assert!(page.sent().await.contains("/order-and-goes"));
    });
}

// What a page that is only read sends goes as it did, though the one before it was worked on and says
// no more of itself than the site both are of: nobody is asked about it.
#[cfg(target_os = "linux")]
#[test]
fn a_page_only_read_counts_its_readers_unasked_after_one_worked_on() {
    on_pages_of(Whose::Web, |page| async move {
        page.opens("chain").await;
        page.told(json!({ "do": "type", "element": "textbox \"Note\"", "text": "a" }))
            .await;
        for url in ["localhost:8130/counts", "reload"] {
            page.told(json!({ "do": "navigate", "url": url })).await;
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            page.told(json!({ "do": "get_page_text" })).await;
            let news = page.browser.news().join("\n");
            assert!(!news.contains("/counted"), "{news}");
        }
        assert!(page.sent().await.contains("/counted"));
        // One that a press led to may go on with what that began, and is not only read.
        page.opens("chain").await;
        let leads = json!({ "do": "left_click", "element": "button \"To one that orders\"" });
        let asks = page.sends_by_itself(&[leads]).await;
        assert!(asks[0].address.contains("/order-round/"), "{asks:?}");
        let _ = page.browser.send_on(Said::No("no".into())).await;
    });
}

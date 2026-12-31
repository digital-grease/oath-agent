//! The page a person watches an agent's browser on and works it by, opened in a browser of the test's
//! own: they are told what typing makes of it before the first key goes anywhere, are asked for a
//! password where a server wants one, and are asked whether what a site knows of them is theirs.
//!
//! It needs a Chromium or one made from it, and passes over a host with none, saying so.

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_browser::state::Whose;
use oath_browser::work::Browser;
use oath_core::ids::{AgentId, BrowserId, SessionId};
use oath_protocol::watching::{
    BrowserDialog, BrowserGiveBackResult, BrowserHands, BrowserInput, BrowserInputResult,
    BrowserLookResult, BrowserPages, BrowserSummary, BrowserTab,
};
use oath_watching::{Page, Watched};
use serde_json::{Value, json};

/// A browser there is not, at a site of the web, and what was done with it.
struct One {
    id: BrowserId,
    now: Mutex<Now>,
    /// That something of it is another than it was last seen.
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct Now {
    theirs: bool,
    dialog: Option<BrowserDialog>,
    done: Vec<String>,
}

impl One {
    fn done(&self) -> Vec<String> {
        self.now.lock().unwrap().done.clone()
    }

    /// Wait until as many things were done with it as `wanted`, the last of all.
    async fn comes_to(&self, wanted: &[&str]) {
        for _ in 0..100 {
            if self
                .done()
                .ends_with(&wanted.iter().map(ToString::to_string).collect::<Vec<_>>())
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{wanted:?}: {:?}", self.done());
    }

    fn browser(&self) -> BrowserSummary {
        BrowserSummary {
            browser_id: self.id,
            session_id: SessionId::generate(),
            agent_id: AgentId::generate(),
            program_task: None,
            pages: BrowserPages::Web,
            signed_in_to: None,
            tabs: vec![BrowserTab {
                name: "web-1".into(),
                address: "https://club.example/".into(),
                title: "Club".into(),
            }],
            doing: None,
            hands: if self.now.lock().unwrap().theirs {
                BrowserHands::Yours
            } else {
                BrowserHands::Agents
            },
        }
    }
}

#[async_trait::async_trait]
impl Watched for One {
    async fn list(&self) -> Result<Vec<BrowserSummary>, String> {
        Ok(vec![self.browser()])
    }

    async fn look(&self, _: BrowserId, _: u64, _: u32) -> Result<BrowserLookResult, String> {
        // Answered once there is something new, as a page that is shown nothing new waits.
        let _ = tokio::time::timeout(Duration::from_secs(60), self.changed.notified()).await;
        Ok(BrowserLookResult {
            browser: self.browser(),
            number: 1,
            picture: None,
            width: 1280,
            height: 800,
            tab: Some("web-1".into()),
            loading: false,
            dialog: self.now.lock().unwrap().dialog.clone(),
            typed_at: Vec::new(),
            asks_for_file: None,
        })
    }

    async fn take_over(&self, _: BrowserId) -> Result<(), String> {
        self.now.lock().unwrap().theirs = true;
        self.changed.notify_one();
        Ok(())
    }

    async fn give_back(
        &self,
        _: BrowserId,
        of_mine: Option<bool>,
    ) -> Result<BrowserGiveBackResult, String> {
        let mut now = self.now.lock().unwrap();
        now.done.push(format!("given back, of theirs {of_mine:?}"));
        now.theirs = of_mine.is_none();
        self.changed.notify_one();
        let at = Some("club.example".to_owned());
        Ok(BrowserGiveBackResult {
            as_you_at: at.clone().filter(|_| of_mine == Some(true)),
            asks_about: at.filter(|_| of_mine.is_none()),
        })
    }

    async fn input(
        &self,
        _: BrowserId,
        inputs: Vec<BrowserInput>,
    ) -> Result<BrowserInputResult, String> {
        let mut now = self.now.lock().unwrap();
        for input in inputs {
            let was = match input {
                BrowserInput::Key { down, key, .. } => {
                    format!("{key} {}", if down { "down" } else { "up" })
                }
                BrowserInput::Answer {
                    accept,
                    words,
                    password,
                } => {
                    now.dialog = None;
                    self.changed.notify_one();
                    format!("answered {accept} {words:?} {password:?}")
                }
                other => format!("{other:?}"),
            };
            now.done.push(was);
        }
        Ok(BrowserInputResult::default())
    }

    async fn end(&self, _: BrowserId) -> Result<(), String> {
        Ok(())
    }
}

/// Do `steps` on the page, each of which must be done.
async fn does(browser: &Browser, steps: Value) {
    let steps = oath_browser::step::read(steps.as_array().unwrap()).unwrap();
    for step in steps {
        let came = browser.step(&step).await;
        let done = came.unwrap_or_else(|why| panic!("{step:?}: {why:?}"));
        assert_ne!(done.held, Some(false), "{step:?}: {}", done.told);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::print_stderr)]
async fn a_person_is_told_what_their_hand_makes_of_it_before_it_does() {
    let program = match oath_execution::browser::Browser::find(None) {
        Ok(browser) => browser.program,
        Err(why) => {
            assert!(std::env::var_os("OATH_TEST_BROWSER").is_none(), "{why}");
            eprintln!("passed over: {why}");
            return;
        }
    };
    let dir = crate::scratch::tempdir().unwrap();
    let mut child = tokio::process::Command::new("/bin/sh")
        .args(["-c", "exec \"$0\" \"$@\" 3<&0 4>&1 </dev/null >/dev/null"])
        .arg(program)
        .arg(format!("--user-data-dir={}", dir.path().display()))
        .args([
            "--headless=new",
            "--remote-debugging-pipe",
            "--no-first-run",
            "--password-store=basic",
            "about:blank",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (to, from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let browser = Browser::open(from, to, Some(Whose::Own), "/nowhere", None)
        .await
        .unwrap();

    let one = Arc::new(One {
        id: BrowserId::generate(),
        now: Mutex::default(),
        changed: tokio::sync::Notify::new(),
    });
    one.changed.notify_one();
    let page = Page::open().await.unwrap();
    let address = page.address().unwrap();
    let (_over, until) = tokio::sync::watch::channel(false);
    tokio::spawn(page.serve(Arc::clone(&one) as Arc<dyn Watched>, until));
    does(
        &browser,
        json!([
            { "do": "navigate", "url": address },
            { "do": "left_click", "element": "button \"Take over\"" },
            { "do": "expect", "text": "It is yours" },
        ]),
    )
    .await;

    // Enter sends what a page holds, so it is asked about as a letter is, and goes nowhere where
    // they would rather not.
    let warns = json!({ "do": "expect", "text": "From the first key you type here" });
    does(
        &browser,
        json!([
            { "do": "key", "keys": "Enter" },
            warns,
            { "do": "left_click", "element": "button \"Not now\"" },
        ]),
    )
    .await;
    assert!(one.done().is_empty(), "{:?}", one.done());
    does(
        &browser,
        json!([
            { "do": "key", "keys": "Enter" },
            warns,
            { "do": "left_click", "element": "button \"Type here\"" },
            { "do": "key", "keys": "a" },
        ]),
    )
    .await;
    one.comes_to(&["Enter down", "Enter up", "a down", "a up"])
        .await;
    assert_eq!(one.done().len(), 4);

    // A server's own question for a name and a password is theirs to answer.
    one.now.lock().unwrap().dialog = Some(BrowserDialog {
        kind: "password".into(),
        message: "https://club.example asks for a name and a password".into(),
    });
    one.changed.notify_one();
    does(
        &browser,
        json!([
            { "do": "expect", "text": "is told neither" },
            { "do": "form_input", "element": "textbox \"Your answer\"", "value": "ada" },
            { "do": "form_input", "element": "textbox \"The password\"", "value": "hush" },
            { "do": "left_click", "element": "button \"OK\"" },
        ]),
    )
    .await;
    one.comes_to(&["answered true Some(\"ada\") Some(\"hush\")"])
        .await;

    // What a site knows of them anew is said to be theirs, or not, before it is given back.
    does(
        &browser,
        json!([
            { "do": "left_click", "element": "button \"Give it back\"" },
            { "do": "expect", "text": "club.example keeps something new" },
            { "do": "left_click", "element": "button \"Yes, it is mine\"" },
        ]),
    )
    .await;
    one.comes_to(&[
        "given back, of theirs None",
        "given back, of theirs Some(true)",
    ])
    .await;
    browser.close().await;
}

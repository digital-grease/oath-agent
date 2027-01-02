//! A browser as a person sees it, and their own hands in it.
//!
//! What its page shows comes as pictures, one at a time and the next only once the last was taken,
//! so that somebody who looks slowly holds nothing up and nobody looking costs nothing.
//!
//! While a person has it they do as they would in any browser of theirs: it goes where they send it
//! and sends what they send. What comes of that is theirs too. What the page logged, asked for and
//! was answered meanwhile is forgotten as they give it back, and so is each name a reading gave a
//! thing on it.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{Browser, LOADING, Stopped, said};
use crate::keys::{Chord, Held, Key};
use crate::seen;
use crate::state::{Cast, Hands, Out, name_of, stop};
use crate::wire::Fault;

const BENEATH: &str = include_str!("../scripts/beneath.js");
const CHOICES: &str = include_str!("../scripts/choices.js");

/// What a page stored under its own name, each with what it says.
const STORED: &str =
    "function () { try { return Object.entries(localStorage).slice(0, 500) } catch { return [] } }";

/// How long nobody looks before its pages are pictured no more. **Provisional**.
const LOOKED_AWAY: Duration = Duration::from_secs(10);

/// How good a picture is, of 100. **Provisional**: words are sharp, and one is a tenth of a
/// megabyte or two.
const HOW_GOOD: u32 = 80;

/// How long a page is asked about what is beneath somebody's hand. **Provisional**.
const BRIEFLY: Duration = Duration::from_millis(500);

/// What a person sees of a browser.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    /// Which picture was the last, counted from one.
    pub number: u64,
    /// It, a JPEG in base64, where it is not the one that was had before.
    pub picture: Option<String>,
    /// How large the page's view is, by its own measure, which a hand's place is told in.
    pub view: (u32, u32),
    /// Each tab: what it is called, where it is and its title.
    pub tabs: Vec<(String, String, String)>,
    /// The one shown.
    pub tab: Option<String>,
    /// Whether it is on its way somewhere.
    pub loading: bool,
    /// The box its page has put up, where it waits on one: what kind, and what it says.
    pub dialog: Option<(String, String)>,
    /// The hosts a person typed at since they have it.
    pub typed_at: Vec<String>,
    /// Which time its page asks for a file, where it waits for one.
    pub asks_for_file: Option<u64>,
}

/// What a person did of a browser that its agent is told as they give it back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Handed {
    /// The hosts they typed at.
    pub typed_at: Vec<String>,
    /// The files its pages gave meanwhile, by the names they are saved by, each with its own.
    pub given: Vec<(String, String)>,
}

/// One thing a person does by hand.
#[derive(Debug, Clone, PartialEq)]
pub enum ByHand {
    /// The pointer moves, a button goes down, or comes up.
    Pointer {
        /// What it does.
        does: Pointer,
        /// Where, in the view.
        at: (f64, f64),
        /// How many presses in a row this is, for a button.
        presses: u32,
        /// The keys held.
        held: Held,
    },
    /// The wheel turns, this far each way.
    Wheel {
        /// Where, in the view.
        at: (f64, f64),
        /// How far across and down.
        by: (f64, f64),
        /// The keys held.
        held: Held,
    },
    /// A key goes down or comes up.
    Key {
        /// Whether it goes down.
        down: bool,
        /// It, and those held with it.
        chord: Chord,
    },
    /// Words put in at once: pasted, or written by what writes for them.
    Words(String),
    /// One of those a list of choices has.
    Choose(usize),
    /// The page's box answered.
    Answer {
        /// Yes, or no.
        accept: bool,
        /// What was written in it: for one that asks for a name and a password, the name.
        words: Option<String>,
        /// The password, for that one.
        password: Option<String>,
    },
    /// To an address, as whole as one is written in a bar.
    Go(String),
    /// Back, or forward.
    Along(bool),
    /// The page again.
    Again,
    /// Another tab.
    Tab(String),
    /// A tab closed.
    CloseTab(String),
}

/// What a pointer does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pointer {
    /// It moves, with the button down where one is.
    Moves(Option<Button>),
    /// A button goes down.
    Down(Button),
    /// It comes up.
    Up(Button),
}

/// A pointer's button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    /// The first.
    Left,
    /// The one that opens what more there is.
    Right,
    /// The wheel's.
    Middle,
}

impl Button {
    const fn name(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::Middle => "middle",
        }
    }

    const fn bit(self) -> u32 {
        match self {
            Self::Left => 1,
            Self::Right => 2,
            Self::Middle => 4,
        }
    }
}

/// What came of a person's hand, for the page they watch it on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Felt {
    /// What the pointer should look like there, as a page names it.
    pub pointer: Option<String>,
    /// The list of choices that came down: where it is, and each with whether it can be taken and
    /// is, as [`ByHand::Choose`] counts them.
    pub choices: Option<Value>,
    /// The words they copied.
    pub copied: Option<String>,
}

impl Browser {
    /// What it shows now, waiting at most `within` for a picture after the one numbered `after`.
    ///
    /// # Errors
    ///
    /// That it is gone.
    pub async fn look(&self, after: u64, within: Duration) -> Result<Seen, Fault> {
        self.picture_it().await?;
        self.until(within, |browser| {
            let known = browser.state.known();
            (known.cast.as_ref()).is_none_or(|cast| cast.number > after && cast.picture.is_some())
        })
        .await;
        if self.wire.ended() {
            return Err(Fault::Ended);
        }
        let mut known = self.state.known();
        let mut picture = None;
        let mut number = 0;
        if let Some(cast) = &mut known.cast {
            cast.looked = Instant::now();
            number = cast.number;
            if cast.number > after {
                picture.clone_from(&cast.picture);
            }
            // The next is made once this was had.
            if let Some(ack) = cast.ack.take() {
                let session = cast.session.clone();
                self.wire.tell(
                    Some(&session),
                    "Page.screencastFrameAck",
                    json!({ "sessionId": ack }),
                );
            }
        }
        let here = known.here();
        let seen = Seen {
            number,
            picture,
            view: here.map_or(super::VIEW, |tab| tab.view),
            tab: here.map(|tab| tab.name.clone()),
            loading: here.is_some_and(|tab| !tab.loading.is_empty()),
            dialog: here
                .and_then(|tab| tab.dialog.as_ref())
                .map(|dialog| (dialog.kind.clone(), dialog.message.clone())),
            tabs: Vec::new(),
            asks_for_file: here
                .and_then(|tab| tab.chooser.as_ref())
                .map(|_| known.choosers),
            typed_at: (known.hands.as_ref())
                .map(|hands| hands.typed_at.iter().cloned().collect())
                .unwrap_or_default(),
        };
        drop(known);
        Ok(Seen {
            tabs: self.shown(),
            ..seen
        })
    }

    /// Have the tab that is shown be pictured, and the one before it no more.
    async fn picture_it(&self) -> Result<(), Fault> {
        let (before, now) = {
            let mut known = self.state.known();
            let here = known
                .here()
                .map(|tab| (tab.session.clone(), tab.target.clone(), tab.view));
            let is_it = |cast: &Cast| {
                here.as_ref()
                    .is_some_and(|(here, ..)| *here == cast.session)
            };
            if known.cast.as_ref().is_some_and(is_it) {
                return Ok(());
            }
            let filmed = known.filmed.as_ref().map(|film| film.of.clone());
            let number = known.cast.as_ref().map_or(0, |cast| cast.number);
            let before = known.cast.take().map(|cast| cast.session);
            if let Some((session, ..)) = &here {
                known.cast = Some(Cast {
                    session: session.clone(),
                    number,
                    picture: None,
                    ack: None,
                    looked: Instant::now(),
                });
            }
            // One that is filmed is pictured already, and goes on being.
            let not_filmed = |session: &String| filmed.as_ref() != Some(session);
            (
                before.filter(not_filmed),
                here.filter(|(session, ..)| not_filmed(session)),
            )
        };
        if let Some(session) = before {
            self.wire
                .tell(Some(&session), "Page.stopScreencast", json!({}));
        }
        let Some((session, target, (width, height))) = now else {
            return Ok(());
        };
        // One in a window is pictured only in front of the others in it.
        let front = json!({ "targetId": target });
        self.wire.tell(None, "Target.activateTarget", front);
        let begun = self
            .wire
            .call(
                Some(&session),
                "Page.startScreencast",
                json!({ "format": "jpeg", "quality": HOW_GOOD, "maxWidth": width,
                        "maxHeight": height, "everyNthFrame": 1 }),
            )
            .await;
        match begun {
            Ok(_) => Ok(()),
            Err(Fault::Ended) => Err(Fault::Ended),
            // One that is not there to be seen yet is asked for with the next look.
            Err(why) => {
                tracing::debug!(%why, "a tab is not pictured yet");
                self.state.known().cast = None;
                Ok(())
            }
        }
    }

    /// Picture it no more, where nobody has looked for a while.
    pub fn nobody_looks(&self) {
        let left = {
            let mut known = self.state.known();
            let away = |cast: &Cast| cast.looked.elapsed() >= LOOKED_AWAY;
            if !known.cast.as_ref().is_some_and(away) {
                return;
            }
            let filmed = known.filmed.as_ref().map(|film| film.of.clone());
            known
                .cast
                .take()
                .map(|cast| cast.session)
                .filter(|session| filmed.as_ref() != Some(session))
        };
        if let Some(session) = left {
            self.wire
                .tell(Some(&session), "Page.stopScreencast", json!({}));
        }
    }

    /// A person has it from here on.
    pub async fn take(&self) {
        let known_by = self.known_by().await;
        let mut known = self.state.known();
        known.hands = Some(Hands {
            given_before: known.downloads.len(),
            known_by,
            ..Hands::default()
        });
        // Where its page was about to go is theirs to say from here on, by going there or not.
        known.go_after(&self.wire);
    }

    /// Whether a site knows whoever is there by something new since they have it, as one signed in
    /// to does though nothing was typed there, by a code or a telephone; or was given a file of
    /// theirs. The host the page is at is that site's.
    pub async fn knows_them_anew(&self) -> bool {
        let now = self.known_by().await;
        let known = self.state.known();
        (known.hands.as_ref())
            .is_some_and(|hands| hands.gave_a_file || !now.is_subset(&hands.known_by))
    }

    /// Whether they typed in it.
    #[must_use]
    pub fn has_been_typed_in(&self) -> bool {
        let known = self.state.known();
        (known.hands.as_ref()).is_some_and(|hands| !hands.typed_at.is_empty())
    }

    /// Whether they gave a page of it a file.
    #[must_use]
    pub fn gave_a_file(&self) -> bool {
        let known = self.state.known();
        known.hands.as_ref().is_some_and(|hands| hands.gave_a_file)
    }

    /// What sites know their visitor by here: each cookie no page's script may read, which is how
    /// a sign-in is kept, and each other that looks like one, of cookies and of what pages stored.
    async fn known_by(&self) -> std::collections::BTreeSet<String> {
        let mut known_by = std::collections::BTreeSet::new();
        // The first visitor's, and each other's that has a tab.
        let mut visitors = vec![json!({})];
        for (context, _) in &self.state.known().contexts {
            visitors.push(json!({ "browserContextId": context }));
        }
        for visitor in visitors {
            let within = Duration::from_secs(5);
            let cookies = self
                .wire
                .call_within(None, "Storage.getCookies", visitor, within)
                .await
                .unwrap_or_default();
            for cookie in cookies["cookies"].as_array().into_iter().flatten() {
                let word = |name: &str| cookie[name].as_str().unwrap_or_default();
                let (name, value) = (word("name"), word("value"));
                if cookie["httpOnly"] == true || crate::sent::is_a_secret(name, value) {
                    known_by.insert(format!("{} {name}={value}", word("domain")));
                }
            }
        }
        let stored = self.of_the_page(STORED, &[]).await;
        for pair in stored.as_array().into_iter().flatten() {
            let word = |at: usize| pair[at].as_str().unwrap_or_default();
            if crate::sent::is_a_secret(word(0), word(1)) {
                known_by.insert(format!("{}={}", word(0), word(1)));
            }
        }
        known_by
    }

    /// Whether a person has it.
    #[must_use]
    pub fn in_hands(&self) -> bool {
        self.state.known().hands.is_some()
    }

    /// Where a person's hand leads its page that it was not let go to yet, the page held.
    #[must_use]
    pub fn leads(&self) -> Option<String> {
        let known = self.state.known();
        known.hands.as_ref()?;
        known.leaving.as_ref().map(|to| to.address.clone())
    }

    /// Let it go there, or have it stay.
    pub fn let_go(&self, may: bool) {
        let Some(leaving) = self.state.known().leaving.take() else {
            return;
        };
        if may {
            if let Ok(address) = crate::address::read(&leaving.address) {
                self.allow(&address.host);
            }
            self.wire.tell(
                None,
                "Fetch.continueRequest",
                json!({ "requestId": leaving.request }),
            );
        } else {
            stop(&self.wire, &leaving.request);
        }
    }

    /// A person gives it back: what its pages logged, asked and were answered meanwhile is
    /// forgotten, and every name given a thing on one.
    pub fn give_back(&self) -> Handed {
        self.let_go(false);
        let mut known = self.state.known();
        let hands = known.hands.take().unwrap_or_default();
        known.news.clear();
        for tab in &mut known.tabs {
            tab.forget();
        }
        Handed {
            typed_at: hands.typed_at.into_iter().collect(),
            given: (known.downloads.iter().enumerate())
                .skip(hands.given_before)
                .map(|(at, file)| (format!("download-{}", at + 1), file.name.clone()))
                .collect(),
        }
    }

    /// Give the page the file it asks for, which it finds at `path`.
    ///
    /// # Errors
    ///
    /// That it asks for none.
    pub async fn hand_it_a_file(&self, path: &str) -> Result<(), Stopped> {
        if !self.in_hands() {
            return said("nobody has taken it over");
        }
        let asked = {
            let mut known = self.state.known();
            known.here_mut().and_then(|tab| tab.chooser.take())
        };
        let Some(asked) = asked else {
            return said("the page asks for no file any more");
        };
        if let Some(hands) = &mut self.state.known().hands {
            hands.gave_a_file = true;
        }
        self.act(
            &asked.session,
            "DOM.setFileInputFiles",
            json!({ "files": [path], "backendNodeId": asked.element }),
        )
        .await
    }

    /// Hold it from here on to what one its person is signed in to `site` with is, since they typed
    /// there: it goes to that site and those `with` it. What ran before, a worker or a line that
    /// was open, was not held so: each such worker is ended, and every page is opened anew.
    pub async fn hold_from_here(&self, site: &str, with: &[String]) {
        // What comes to be held as this is done is let go of below, and is nobody's to be told of.
        self.state.known().working = true;
        self.hold_to(site, with);
        let there = self
            .wire
            .call(None, "Target.getTargets", json!({}))
            .await
            .unwrap_or_default();
        let background = |there: &Value| -> Vec<Value> {
            let all = there["targetInfos"].as_array().into_iter().flatten();
            all.filter(|target| {
                matches!(
                    target["type"].as_str(),
                    Some("service_worker" | "shared_worker")
                )
            })
            .map(|target| target["targetId"].clone())
            .collect()
        };
        let began = std::time::Instant::now();
        let mut left = background(&there);
        // Each is told to go, and is there for a moment longer, asking for things.
        while !left.is_empty() && began.elapsed() < LOADING {
            for target in &left {
                if let Some(worker) = target.as_str() {
                    self.state.known().is_ended(worker);
                }
                let params = json!({ "targetId": target });
                let _ = self.wire.call(None, "Target.closeTarget", params).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            let there = self.wire.call(None, "Target.getTargets", json!({})).await;
            left = background(&there.unwrap_or_default());
        }
        let (tabs, held) = {
            let mut known = self.state.known();
            known.lines_open.clear();
            known.working = false;
            known.gives_up_going(&self.wire, |_| true);
            // Each is opened anew whatever it would send meanwhile, which nobody is asked about.
            let pages: Vec<_> = (known.tabs.iter())
                .map(|tab| ((tab.name.clone(), tab.documents), Out::Anew))
                .collect();
            known.going = pages;
            let tabs: Vec<String> = known.tabs.iter().map(|tab| tab.session.clone()).collect();
            (tabs, std::mem::take(&mut known.changing))
        };
        // What was asked for meanwhile, by a script that is ended or a page about to begin again, is
        // nobody's any more.
        for request in held.into_iter().filter_map(|held| held.request) {
            stop(&self.wire, &request);
        }
        for session in tabs {
            // Those of the sites it was at before stay registered: none is asked from here on.
            let _ = self
                .wire
                .call_within(
                    Some(&session),
                    "Network.setBypassServiceWorker",
                    json!({ "bypass": true }),
                    LOADING,
                )
                .await;
            let _ = self
                .wire
                .call_within(Some(&session), "Page.reload", json!({}), LOADING)
                .await;
        }
        // Whoever goes on with it finds the pages there, and not what was.
        self.until(LOADING, |browser| {
            let known = browser.state.known();
            (known.tabs.iter()).all(|tab| {
                let page = (tab.name.clone(), tab.documents);
                tab.loading.is_empty() && !known.going.contains(&(page, Out::Anew))
            })
        })
        .await;
    }

    /// Do what a person did by hand.
    ///
    /// # Errors
    ///
    /// Why it could not be done.
    pub async fn by_hand(&self, what: &ByHand) -> Result<Felt, Stopped> {
        if !self.in_hands() {
            return said("nobody has taken it over");
        }
        self.come_to_the_front().await;
        let mut felt = Felt::default();
        match what {
            ByHand::Pointer {
                does,
                at,
                presses,
                held,
            } => {
                let (kind, button, buttons) = match does {
                    Pointer::Moves(down) => {
                        ("mouseMoved", *down, down.map_or(0, |button| button.bit()))
                    }
                    Pointer::Down(button) => ("mousePressed", Some(*button), button.bit()),
                    Pointer::Up(button) => ("mouseReleased", Some(*button), 0),
                };
                let (session, _) = self.here()?;
                self.act(
                    &session,
                    "Input.dispatchMouseEvent",
                    json!({ "type": kind, "x": at.0, "y": at.1, "modifiers": held.bits(),
                            "button": button.map_or("none", Button::name), "buttons": buttons,
                            "clickCount": presses }),
                )
                .await?;
                match does {
                    Pointer::Moves(None) => {
                        let shape = self.of_the_page(BENEATH, &[json!(at.0), json!(at.1)]).await;
                        felt.pointer = shape.as_str().map(|shape| seen::cut(shape, 40));
                    }
                    Pointer::Up(Button::Left) => {
                        let choices = self.of_the_page(CHOICES, &[Value::Null]).await;
                        felt.choices = Some(choices).filter(|choices| !choices.is_null());
                    }
                    _ => {}
                }
            }
            ByHand::Wheel { at, by, held } => {
                let (session, _) = self.here()?;
                self.act(
                    &session,
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseWheel", "x": at.0, "y": at.1, "deltaX": by.0,
                            "deltaY": by.1, "modifiers": held.bits() }),
                )
                .await?;
            }
            ByHand::Key { down, chord } => {
                if *down && chord.text().is_some() {
                    self.typed();
                }
                let copies =
                    (chord.held.ctrl || chord.held.meta) && chord.key.key.eq_ignore_ascii_case("c");
                if *down && copies {
                    let words = self
                        .of_the_page("function () { return String(getSelection()) }", &[])
                        .await;
                    felt.copied = (words.as_str())
                        .filter(|words| !words.is_empty())
                        .map(|words| words.chars().take(1_000_000).collect());
                }
                self.key(if *down { "keyDown" } else { "keyUp" }, chord)
                    .await?;
            }
            ByHand::Words(words) => {
                self.typed();
                let (session, _) = self.here()?;
                self.act(&session, "Input.insertText", json!({ "text": words }))
                    .await?;
            }
            ByHand::Choose(index) => {
                // Its own list goes, which nobody is shown.
                let escape = Chord {
                    held: Held::default(),
                    key: Key {
                        key: "Escape".to_owned(),
                        code: "Escape".to_owned(),
                        number: 27,
                        text: None,
                    },
                };
                self.key("keyDown", &escape).await?;
                self.key("keyUp", &escape).await?;
                self.typed();
                self.of_the_page(CHOICES, &[json!(index)]).await;
            }
            ByHand::Answer {
                accept,
                words,
                password,
            } => {
                let dialog = self.state.known().here().and_then(|tab| tab.dialog.clone());
                let Some(dialog) = dialog else {
                    return Ok(felt);
                };
                if words.is_some() {
                    self.typed();
                }
                // The page that asks is not there yet, and it is theirs at whoever asks.
                if let (Some(asker), true) = (&dialog.asker, accept)
                    && let Some(hands) = &mut self.state.known().hands
                {
                    hands.typed_at.insert(name_of(asker).to_owned());
                }
                if let Some(request) = &dialog.request {
                    let name = words.as_deref().unwrap_or_default();
                    let given = (name, password.as_deref().unwrap_or_default());
                    self.name_and_password(request, accept.then_some(given));
                    return Ok(felt);
                }
                let mut params = json!({ "accept": accept });
                if let Some(words) = words {
                    params["promptText"] = words.as_str().into();
                }
                self.call(&dialog.session, "Page.handleJavaScriptDialog", params)
                    .await?;
            }
            ByHand::Go(address) => {
                let address = crate::address::read(address).map_err(Stopped::Said)?;
                let (session, _) = self.here()?;
                if let Some(hands) = &mut self.state.known().hands {
                    hands.goes_to = Some(address.text.clone());
                }
                self.wire.tell(
                    Some(&session),
                    "Page.navigate",
                    json!({ "url": address.text }),
                );
            }
            ByHand::Along(forward) => {
                let (session, _) = self.here()?;
                let history = self
                    .call(&session, "Page.getNavigationHistory", json!({}))
                    .await?;
                let at = history["currentIndex"].as_u64().unwrap_or_default();
                let to = if *forward {
                    Some(at + 1)
                } else {
                    at.checked_sub(1)
                };
                let entry = to
                    .and_then(|to| usize::try_from(to).ok())
                    .and_then(|to| history["entries"].get(to))
                    .filter(|entry| entry["url"] != "about:blank");
                if let Some(entry) = entry {
                    self.wire.tell(
                        Some(&session),
                        "Page.navigateToHistoryEntry",
                        json!({ "entryId": entry["id"] }),
                    );
                }
            }
            ByHand::Again => {
                let (session, _) = self.here()?;
                self.wire.tell(Some(&session), "Page.reload", json!({}));
            }
            ByHand::Tab(name) => {
                let mut known = self.state.known();
                if known.tabs.iter().any(|tab| tab.name == *name) {
                    known.here = Some(name.clone());
                }
            }
            ByHand::CloseTab(name) => {
                self.close_tab(Some(name)).await?;
            }
        }
        Ok(felt)
    }

    /// A person typed where it is.
    fn typed(&self) {
        let mut known = self.state.known();
        let host = known
            .here()
            .and_then(|tab| crate::window::address_of(&tab.address))
            .map(|address| crate::window::host_of(&address).to_owned());
        if let (Some(host), Some(hands)) = (host, &mut known.hands) {
            hands.typed_at.insert(host);
        }
    }

    /// What `function` of the host's own comes to in the page that is shown, null where it comes to
    /// nothing soon.
    async fn of_the_page(&self, function: &str, arguments: &[Value]) -> Value {
        let (session, frame) = {
            let known = self.state.known();
            match known.here() {
                Some(tab) if tab.dialog.is_none() => (tab.session.clone(), tab.target.clone()),
                _ => return Value::Null,
            }
        };
        let ask = |method: &'static str, params: Value| {
            self.wire
                .call_within(Some(&session), method, params, BRIEFLY)
        };
        let world = ask(
            "Page.createIsolatedWorld",
            json!({ "frameId": frame, "worldName": "oath" }),
        )
        .await;
        let Ok(world) = world else { return Value::Null };
        let arguments: Vec<Value> = arguments
            .iter()
            .map(|value| json!({ "value": value }))
            .collect();
        ask(
            "Runtime.callFunctionOn",
            json!({ "functionDeclaration": function, "arguments": arguments,
                    "returnByValue": true, "executionContextId": world["executionContextId"] }),
        )
        .await
        .map_or(Value::Null, |came| came["result"]["value"].clone())
    }
}

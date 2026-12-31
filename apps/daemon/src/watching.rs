//! A person at an agent's browser, between the protocol and the runtime.

use std::sync::Arc;
use std::time::Duration;

use oath_browser::keys::{Chord, Held, Key};
use oath_browser::work::{Button, ByHand, Felt, Pointer, Seen};
use oath_core::ids::PrincipalId;
use oath_protocol::watching::{
    BrowserChoices, BrowserDialog, BrowserHands, BrowserInput, BrowserInputResult,
    BrowserLookResult, BrowserSummary, BrowserTab, HeldKeys, MAX_FILE_PART, MAX_INPUT_WORDS,
    MAX_INPUTS, MAX_LOOK_WAIT_MS, PointerButton, PointerDoes,
};
use oath_runtime::browsers::{AtWork, Browsers, NotDone};

use crate::error::{DaemonError, DaemonResult};

/// What stands in a person's way, as a client is told it.
pub(crate) fn not_done(why: &NotDone) -> DaemonError {
    DaemonError::Runtime(oath_runtime::RuntimeError::Refused(why.to_string()))
}

/// The browsers of `runtime`.
pub(crate) fn of(runtime: &dyn oath_runtime::SessionRuntime) -> DaemonResult<Browsers> {
    runtime.browsers().ok_or_else(|| {
        DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
            "this host runs no browser".to_owned(),
        ))
    })
}

/// `one` as `by` is shown it.
#[must_use]
pub fn summary(one: AtWork, by: PrincipalId) -> BrowserSummary {
    BrowserSummary {
        browser_id: one.id,
        session_id: one.session_id,
        agent_id: one.agent_id,
        program_task: one.program,
        pages: one.pages.into(),
        signed_in_to: one.site,
        tabs: tabs(one.tabs),
        doing: one.doing,
        hands: match one.taken_by {
            None => BrowserHands::Agents,
            Some(who) if who == by => BrowserHands::Yours,
            Some(_) => BrowserHands::Anothers,
        },
    }
}

fn tabs(tabs: Vec<(String, String, String)>) -> Vec<BrowserTab> {
    tabs.into_iter()
        .map(|(name, address, title)| BrowserTab {
            name,
            address,
            title,
        })
        .collect()
}

/// How long a look that asked for `wait_ms` waits.
#[must_use]
pub fn waits(wait_ms: u32) -> Duration {
    Duration::from_millis(u64::from(wait_ms.min(MAX_LOOK_WAIT_MS)))
}

/// What is seen of `browser`.
#[must_use]
pub fn look(browser: BrowserSummary, seen: Seen) -> BrowserLookResult {
    BrowserLookResult {
        browser: BrowserSummary {
            tabs: tabs(seen.tabs),
            ..browser
        },
        number: seen.number,
        picture: seen.picture,
        width: seen.view.0,
        height: seen.view.1,
        tab: seen.tab,
        loading: seen.loading,
        dialog: seen
            .dialog
            .map(|(kind, message)| BrowserDialog { kind, message }),
        typed_at: seen.typed_at,
        asks_for_file: seen.asks_for_file,
    }
}

const fn held(keys: HeldKeys) -> Held {
    Held {
        alt: keys.alt,
        ctrl: keys.ctrl,
        meta: keys.meta,
        shift: keys.shift,
    }
}

/// What a person did, as this host does it.
#[derive(Debug, Clone, PartialEq)]
pub enum Done {
    /// With their hands.
    ByHand(ByHand),
    /// The next part of a file they give the page, and whether it is the last.
    File(String, Vec<u8>, bool),
}

/// `inputs` as hands do them.
///
/// # Errors
///
/// Why one of them is none.
pub fn by_hand(inputs: Vec<BrowserInput>) -> Result<Vec<Done>, String> {
    if inputs.len() > MAX_INPUTS {
        return Err(format!("one request carries at most {MAX_INPUTS} inputs"));
    }
    inputs
        .into_iter()
        .map(|input| match input {
            BrowserInput::File { name, part, last } => {
                use base64::Engine as _;
                let part = base64::engine::general_purpose::STANDARD
                    .decode(part)
                    .ok()
                    .filter(|part| part.len() <= MAX_FILE_PART)
                    .ok_or_else(|| format!("a part is at most {MAX_FILE_PART} bytes, in base64"))?;
                Ok(Done::File(name, part, last))
            }
            input => one_by_hand(input).map(Done::ByHand),
        })
        .collect()
}

fn one_by_hand(input: BrowserInput) -> Result<ByHand, String> {
    let at = |x: i32, y: i32| (f64::from(x), f64::from(y));
    let short = |words: String| {
        if words.len() > MAX_INPUT_WORDS {
            Err(format!("one input is at most {MAX_INPUT_WORDS} bytes"))
        } else {
            Ok(words)
        }
    };
    Ok(match input {
        BrowserInput::Pointer {
            does,
            x,
            y,
            button,
            presses,
            held: keys,
        } => {
            let button = button.map(|button| match button {
                PointerButton::Left => Button::Left,
                PointerButton::Right => Button::Right,
                PointerButton::Middle => Button::Middle,
            });
            let named = || button.ok_or_else(|| "name the button".to_owned());
            ByHand::Pointer {
                does: match does {
                    PointerDoes::Moves => Pointer::Moves(button),
                    PointerDoes::Down => Pointer::Down(named()?),
                    PointerDoes::Up => Pointer::Up(named()?),
                },
                at: at(x, y),
                presses: presses.min(3),
                held: held(keys),
            }
        }
        BrowserInput::Wheel {
            x,
            y,
            across,
            down,
            held: keys,
        } => ByHand::Wheel {
            at: at(x, y),
            by: at(across, down),
            held: held(keys),
        },
        BrowserInput::Key {
            down,
            key,
            code,
            number,
            held: keys,
        } => {
            let key = short(key)?;
            // One sign is what the key types, and a longer name is what it is called.
            let text = match key.as_str() {
                "Enter" => Some("\r".to_owned()),
                one if one.chars().count() == 1 => Some(one.to_owned()),
                _ => None,
            };
            ByHand::Key {
                down,
                chord: Chord {
                    held: held(keys),
                    key: Key {
                        key,
                        code: short(code)?,
                        number,
                        text,
                    },
                },
            }
        }
        BrowserInput::Words { words } => ByHand::Words(short(words)?),
        BrowserInput::Choose { index } => {
            ByHand::Choose(usize::try_from(index).unwrap_or(usize::MAX))
        }
        BrowserInput::Answer {
            accept,
            words,
            password,
        } => ByHand::Answer {
            accept,
            words: words.map(short).transpose()?,
            password: password.map(short).transpose()?,
        },
        BrowserInput::File { .. } => return Err("a file is given in parts".to_owned()),
        BrowserInput::Go { address } => ByHand::Go(short(address)?),
        BrowserInput::Back => ByHand::Along(false),
        BrowserInput::Forward => ByHand::Along(true),
        BrowserInput::Reload => ByHand::Again,
        BrowserInput::Tab { name } => ByHand::Tab(name),
        BrowserInput::CloseTab { name } => ByHand::CloseTab(name),
    })
}

/// Do `what` in the browser `id` of `browsers`, which `by` has, in order.
pub(crate) async fn done(
    browsers: &Browsers,
    by: PrincipalId,
    id: oath_core::ids::BrowserId,
    what: Vec<Done>,
) -> DaemonResult<BrowserInputResult> {
    let mut all = Felt::default();
    for one in what {
        let came = match one {
            Done::ByHand(one) => browsers.by_hand(by, id, &[one]).await,
            Done::File(name, part, last) => browsers
                .hand_it_a_file(by, id, &name, part, last)
                .await
                .map(|()| Felt::default()),
        };
        all = both(all, came.map_err(|why| not_done(&why))?);
    }
    Ok(felt(all))
}

/// A browser no agent has, which its person alone works by hand.
#[derive(Debug, Clone)]
pub struct Alone {
    pages: Arc<oath_browser::work::Browser>,
    summary: BrowserSummary,
}

impl Alone {
    /// `pages`, in their hands already.
    #[must_use]
    pub fn new(pages: Arc<oath_browser::work::Browser>) -> Self {
        let summary = BrowserSummary {
            browser_id: oath_core::ids::BrowserId::generate(),
            // Of no session: nobody is told these, and nothing is looked up by them.
            session_id: oath_core::ids::SessionId::generate(),
            agent_id: oath_core::ids::AgentId::generate(),
            program_task: None,
            pages: oath_protocol::watching::BrowserPages::Web,
            signed_in_to: None,
            tabs: Vec::new(),
            doing: None,
            hands: BrowserHands::Yours,
        };
        Self { pages, summary }
    }

    /// It, as one is listed.
    #[must_use]
    pub fn listed(&self) -> BrowserSummary {
        BrowserSummary {
            tabs: tabs(self.pages.shown()),
            ..self.summary.clone()
        }
    }

    /// It as it is now.
    ///
    /// # Errors
    ///
    /// That it has ended.
    pub async fn look(&self, after: u64, wait_ms: u32) -> Result<BrowserLookResult, String> {
        let seen = self.pages.look(after, waits(wait_ms)).await;
        let seen = seen.map_err(|why| why.to_string())?;
        Ok(look(self.summary.clone(), seen))
    }

    /// Do `inputs` in it, in order.
    ///
    /// # Errors
    ///
    /// Why one could not be done.
    pub async fn input(&self, inputs: Vec<BrowserInput>) -> Result<BrowserInputResult, String> {
        let mut all = Felt::default();
        for one in by_hand(inputs)? {
            let Done::ByHand(one) = one else {
                return Err("no file is given to a page as you sign in".to_owned());
            };
            let came = self.pages.by_hand(&one).await.map_err(|why| match why {
                oath_browser::work::Stopped::Said(why) => why,
                _ => "the browser has ended".to_owned(),
            })?;
            all = both(all, came);
        }
        Ok(felt(all))
    }
}

/// What came of two things done one after the other.
fn both(before: Felt, after: Felt) -> Felt {
    Felt {
        pointer: after.pointer.or(before.pointer),
        choices: after.choices.or(before.choices),
        copied: after.copied.or(before.copied),
    }
}

/// What came of them, for whoever watches.
#[must_use]
pub fn felt(felt: Felt) -> BrowserInputResult {
    BrowserInputResult {
        pointer: felt.pointer,
        choices: felt
            .choices
            .and_then(|choices| serde_json::from_value::<BrowserChoices>(choices).ok()),
        copied: felt.copied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_types_the_sign_it_is_and_one_with_a_name_types_nothing() {
        let key = |key: &str| {
            let input = BrowserInput::Key {
                down: true,
                key: key.to_owned(),
                code: String::new(),
                number: 0,
                held: HeldKeys::default(),
            };
            match one_by_hand(input).unwrap() {
                ByHand::Key { chord, .. } => chord.key.text,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(key("a").as_deref(), Some("a"));
        assert_eq!(key("é").as_deref(), Some("é"));
        assert_eq!(key("Enter").as_deref(), Some("\r"));
        assert_eq!(key("ArrowLeft"), None);
        assert!(by_hand(vec![BrowserInput::Back; MAX_INPUTS + 1]).is_err());
    }
}

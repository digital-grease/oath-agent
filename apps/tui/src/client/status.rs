//! What the status bar and the terminal's title say: the turn's state, the
//! session's usage and cost, the context's fill and a change's "restart to
//! apply".
//!
//! Read from the frames the client already receives and nothing more: the
//! snapshot an attach gives, then each frame. The session's usage is the
//! snapshot's, then every call's `inference.invocation.completed` after the
//! snapshot's position, so a replayed call is never counted twice; whether
//! it has a price is decided as a turn's is
//! ([`oath_core::session::Priced::and`]). The context's fill is the last
//! turn's end's, its colour changing at [`FILL_WARN`] and [`FILL_ALARM`].
//!
//! **What the running turn names.** The bar would name the outstanding call's
//! deployment, but no frame names one, since a client is shown a
//! deployment's configured model and never its identity, so the bar names the
//! route the snapshot gave, its model, until the next snapshot: a choice that
//! adds nothing to the wire for a layout.

use oath_core::session::Priced;
use oath_protocol::dto::SessionSnapshot;
use oath_protocol::envelope::EventFrame;

/// The fill, in percent, from which the bar's fill is drawn as a warning.
///
/// **Provisional**: a fifth of the window left is when a person may want to
/// compact or start afresh.
pub const FILL_WARN: u64 = 80;

/// The fill, in percent, from which it is drawn as an alarm.
///
/// **Provisional**: the next call may not fit.
pub const FILL_ALARM: u64 = 95;

/// How many cells the fill's bar has.
const FILL_CELLS: u64 = 10;

/// A cell of the fill's bar: a thin line, filled and not told apart by
/// their elements (after the block characters were found blocky).
pub const FILL_CELL: char = '━';

/// The context's fill as the status bar draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fill {
    /// Its words: `ctx 34%`.
    pub words: String,
    /// The bar's cells the context has filled.
    pub filled: String,
    /// The bar's cells it has not.
    pub track: String,
    /// Its level.
    pub level: FillLevel,
}

/// How full the window is, as the bar draws it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillLevel {
    /// Below [`FILL_WARN`].
    Ordinary,
    /// From [`FILL_WARN`].
    Warn,
    /// From [`FILL_ALARM`].
    Alarm,
}

impl FillLevel {
    /// The level of a fill of `percent`.
    #[must_use]
    pub const fn of(percent: u64) -> Self {
        if percent >= FILL_ALARM {
            Self::Alarm
        } else if percent >= FILL_WARN {
            Self::Warn
        } else {
            Self::Ordinary
        }
    }
}

/// The session's usage so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Tokens sent.
    pub input_tokens: u64,
    /// Tokens generated.
    pub output_tokens: u64,
    /// The cost of the calls with one, in micro-units.
    pub cost_micros: u64,
    /// Whether the whole has a price; `None` while nothing contributed.
    pub priced: Option<Priced>,
    /// How many calls contributed.
    pub invocations: u64,
}

/// What the status bar and the title know beyond the client's own state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// `[notify] bell`: whether the client rings the terminal's bell when
    /// the session wants its person.
    pub bell: bool,
    /// A turn of the root agent ended, live, and no key was pressed since:
    /// the title says "finished".
    pub finished: bool,
    /// The tick the running turn started at, where the client saw it start.
    pub started_at: Option<u64>,
    /// The running turn's latest failed call's class, in words, and how
    /// many of its calls failed since one answered: the turn retrying.
    pub retry: Option<(String, u32)>,
    /// What the running turn waits for before its next call, a provider's
    /// limit, and the tick it is tried again at.
    pub limit: Option<(String, u64)>,
    /// Whether the session is paused.
    pub paused: bool,
    /// Why a daemon held the session's task for its person, shortened.
    pub held: Option<String>,
    /// The model the session's route holds, as the snapshot named it.
    pub route: Option<String>,
    /// What the daemon's word of a change to its configuration or its
    /// executable asks for, until it is done.
    pub changed: Option<&'static str>,
    /// The snapshot's position: a call at or before it is in its usage.
    pub since: Option<u64>,
    /// The session's usage so far.
    pub tally: Tally,
    /// The last turn's end's context: its input and its route's window.
    pub fill: Option<(u64, u64)>,
}

impl Status {
    /// Nothing known yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bell: false,
            finished: false,
            started_at: None,
            retry: None,
            limit: None,
            paused: false,
            held: None,
            route: None,
            changed: None,
            since: None,
            tally: Tally {
                input_tokens: 0,
                output_tokens: 0,
                cost_micros: 0,
                priced: None,
                invocations: 0,
            },
            fill: None,
        }
    }

    /// What an attach's snapshot says.
    pub fn snapshot(&mut self, snapshot: &SessionSnapshot) {
        let usage = &snapshot.usage;
        self.tally = Tally {
            input_tokens: usage.sent_tokens(),
            output_tokens: usage.output_tokens,
            cost_micros: usage.cost_micros.unwrap_or(0),
            priced: usage.priced.map(Into::into).or_else(|| {
                // A snapshot from a host that does not say whether its total
                // has a price claims none for a cost it did not report.
                (usage.invocations > 0).then(|| {
                    if usage.cost_micros.is_some() {
                        Priced::Priced
                    } else {
                        Priced::Unpriced
                    }
                })
            }),
            invocations: usage.invocations,
        };
        self.since = snapshot.cursor.to_global_seq().map(|seq| seq.get());
        self.route = snapshot.route.as_ref().map(|route| route.model.clone());
        self.paused = snapshot.session.status == oath_protocol::dto::SessionState::Paused;
        self.held = snapshot
            .session
            .held
            .as_ref()
            .map(crate::render::held_reason);
        if snapshot.current_turn_id.is_none() {
            self.started_at = None;
            self.retry = None;
            self.limit = None;
        }
    }

    /// What one frame says, at tick `ticks`.
    pub fn frame(&mut self, frame: &EventFrame, ticks: u64) {
        let body = &frame.data;
        match frame.event.as_str() {
            "turn.started" => {
                self.started_at = Some(ticks);
                self.retry = None;
                self.limit = None;
                self.held = None;
            }
            "inference.waiting" => {
                self.limit = oath_protocol::inference_words::waiting(frame).map(|waiting| {
                    let ticks_long = u64::try_from(waiting.length.as_millis())
                        .unwrap_or(u64::MAX)
                        .div_ceil(super::TICK_MILLIS);
                    (waiting.on, ticks.saturating_add(ticks_long))
                });
            }
            "inference.invocation.completed" => {
                self.limit = None;
                let failed = body.get("finish_reason").and_then(|v| v.as_str()) == Some("ERROR");
                if failed {
                    let class = body
                        .get("error_class")
                        .and_then(|class| serde_json::from_value(class.clone()).ok())
                        .map_or_else(|| "a failure".to_owned(), crate::render::class_words);
                    let count = self.retry.as_ref().map_or(0, |(_, n)| *n) + 1;
                    self.retry = Some((class, count));
                } else {
                    self.retry = None;
                }
                if self.counts(frame) {
                    self.add(body.get("usage"), body.get("finish_reason"));
                }
            }
            "turn.completed" => {
                self.started_at = None;
                self.retry = None;
                self.limit = None;
                if let Some(context) = body.get("usage").and_then(|usage| usage.get("context")) {
                    let field = |name: &str| context.get(name).and_then(serde_json::Value::as_u64);
                    if let (Some(input), Some(limit)) =
                        (field("input_tokens"), field("context_limit"))
                        && limit > 0
                    {
                        self.fill = Some((input, limit));
                    }
                }
            }
            "session.paused" => self.paused = true,
            "session.resumed" => self.paused = false,
            "task.continuation.held" => {
                self.held = serde_json::from_value::<oath_protocol::dto::HeldTask>(body.clone())
                    .ok()
                    .map(|held| crate::render::held_reason(&held));
            }
            "daemon.configuration_changed" => {
                let said = |name: &str| {
                    frame.data.get(name).and_then(serde_json::Value::as_bool) == Some(true)
                };
                self.changed = if said("executable_replaced") {
                    Some("restart to apply")
                } else {
                    (!said("taken")).then_some("reload to apply")
                };
            }
            _ => {}
        }
    }

    /// Whether a call's frame is beyond the snapshot, so not yet in its
    /// usage: one at or before the snapshot's position, a replayed one, is.
    fn counts(&self, frame: &EventFrame) -> bool {
        let at = frame.cursor.and_then(|cursor| cursor.to_global_seq());
        match (at, self.since) {
            (Some(at), Some(since)) => at.get() > since,
            // A frame with no position is live; a snapshot with none was
            // taken before anything.
            _ => true,
        }
    }

    /// Add one call's usage, as its frame's body gives it.
    fn add(&mut self, usage: Option<&serde_json::Value>, finish: Option<&serde_json::Value>) {
        let Some(usage) = usage else {
            return;
        };
        let count = |name: &str| {
            usage
                .get(name)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        // Every input token sent, fresh, read from a cache and written to
        // one, as a turn's line says it.
        let input = count("input_tokens")
            .saturating_add(count("cached_input_tokens"))
            .saturating_add(count("cache_write_tokens"));
        let output = count("output_tokens");
        let finish = finish.and_then(|finish| {
            serde_json::from_value::<oath_protocol::dto::FinishReason>(finish.clone()).ok()
        });
        let unanswered = matches!(
            finish,
            None | Some(
                oath_protocol::dto::FinishReason::Cancelled
                    | oath_protocol::dto::FinishReason::Error
                    | oath_protocol::dto::FinishReason::Unknown
            )
        );
        // A call that contributed nothing, as a turn's sum leaves it out.
        if input == 0 && output == 0 && unanswered {
            return;
        }
        let priced = usage
            .get("priced")
            .and_then(|priced| {
                serde_json::from_value::<oath_protocol::dto::Priced>(priced.clone()).ok()
            })
            .map_or(
                // A call whose frame does not say is priced by its cost.
                if usage.get("cost_micros").is_some_and(|c| !c.is_null()) {
                    Priced::Priced
                } else {
                    Priced::Unpriced
                },
                Into::into,
            );
        let tally = &mut self.tally;
        tally.input_tokens = tally.input_tokens.saturating_add(input);
        tally.output_tokens = tally.output_tokens.saturating_add(output);
        tally.cost_micros = tally.cost_micros.saturating_add(count("cost_micros"));
        tally.priced = Some(tally.priced.map_or(priced, |so_far| so_far.and(priced)));
        tally.invocations += 1;
    }

    /// The turn's state in words: idle, running for how long and on what,
    /// waiting for a provider's limit and how much longer, retrying with its
    /// class and attempt, waiting on the person, paused, cancelling, or held
    /// and why.
    #[must_use]
    pub fn state_words(
        &self,
        waiting: usize,
        running: bool,
        cancelling: bool,
        ticks: u64,
    ) -> String {
        if waiting > 0 {
            return format!("waiting on you ({waiting})");
        }
        if let Some(held) = &self.held {
            return format!("held: {held}");
        }
        if self.paused {
            return "paused".to_owned();
        }
        if !running {
            return "idle".to_owned();
        }
        if cancelling {
            return "cancelling".to_owned();
        }
        // Until it has passed: the call it waited to make is then under way.
        if let Some((on, until)) = self.limit.as_ref().filter(|(_, until)| ticks < *until) {
            return format!("waiting {} for {on}", elapsed(until.saturating_sub(ticks)));
        }
        if let Some((class, failed)) = &self.retry {
            return format!("retrying ({class}, attempt {})", failed + 1);
        }
        let mut said = "running".to_owned();
        if let Some(started) = self.started_at {
            said.push(' ');
            said.push_str(&elapsed(ticks.saturating_sub(started)));
        }
        if let Some(route) = &self.route {
            said.push_str(" on ");
            said.push_str(&oath_core::text::reveal(route));
        }
        said
    }

    /// The session's tokens so far, and with `cost` its cost, "not priced"
    /// or "ChatGPT plan"; `None` before any call contributed.
    #[must_use]
    pub fn usage_words(&self, cost: bool) -> Option<String> {
        let tally = &self.tally;
        let priced = tally.priced?;
        let mut said = format!(
            "{} in {} out",
            crate::render::tokens(tally.input_tokens),
            crate::render::tokens(tally.output_tokens)
        );
        if cost {
            said.push_str(" · ");
            said.push_str(&match priced {
                Priced::Priced => crate::render::cost(tally.cost_micros),
                Priced::Unpriced => "not priced".to_owned(),
                Priced::Plan => "ChatGPT plan".to_owned(),
            });
        }
        Some(said)
    }

    /// The context's fill, as a percentage and a short bar, and its level;
    /// `None` before a turn's end said one.
    #[must_use]
    pub fn fill_words(&self) -> Option<Fill> {
        let (input, limit) = self.fill?;
        let percent = crate::render::percent(input, limit);
        let cells = (percent.min(100) * FILL_CELLS).div_ceil(100);
        let cell = |n: u64| {
            std::iter::repeat_n(FILL_CELL, usize::try_from(n).unwrap_or(0)).collect::<String>()
        };
        Some(Fill {
            words: format!("ctx {percent}%"),
            filled: cell(cells),
            track: cell(FILL_CELLS - cells),
            level: FillLevel::of(percent),
        })
    }

    /// What the bar's right says when nothing else is shown: a change's
    /// "reload to apply", until it is taken up, or, for another oath,
    /// "restart to apply", until the client is restarted.
    #[must_use]
    pub const fn restart_words(&self) -> Option<&'static str> {
        self.changed
    }
}

/// A running time, from ticks of the client's loop: `12s`, `2m05s`.
#[must_use]
pub fn elapsed(ticks: u64) -> String {
    let seconds = ticks.saturating_mul(super::TICK_MILLIS) / 1000;
    if seconds < 60 {
        format!("{seconds}s")
    } else {
        format!("{}m{:02}s", seconds / 60, seconds % 60)
    }
}

/// The terminal's title (OSC 2) for a client of the session `label`, and
/// what the session asks of its person: "waiting" while a question waits,
/// "finished" after a turn's end until the next key, else its state.
#[must_use]
pub fn title(label: Option<&str>, waiting: bool, finished: bool, running: bool) -> String {
    let state = if waiting {
        "waiting"
    } else if finished {
        "finished"
    } else if running {
        "running"
    } else {
        "idle"
    };
    match label {
        Some(label) => format!("oath {label} {state}"),
        None => format!("oath {state}"),
    }
}

/// The escape that sets a terminal's title to `text`: OSC 2, every
/// character that is not printable left out, so nothing in a title can end
/// the escape early or move the cursor.
#[must_use]
pub fn title_escape(text: &str) -> String {
    let printable: String = text.chars().filter(|c| !c.is_control()).collect();
    format!("\u{1b}]2;{printable}\u{7}")
}

//! What a program tells its client as it works, read from
//! `session/update`. A word this host does not know is passed over: the
//! protocol grows by adding kinds of update.

use std::collections::BTreeMap;

use oath_core::program_agent::{ProgramCost, ProgramStepKind};
use serde_json::Value;

use super::client::{Setting, settings};

/// Tokens a program says one turn used so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TurnUsage {
    /// Sent to its model and not cached.
    pub input: u64,
    /// Sent and cached.
    pub cached: u64,
    /// Written by its model, its reasoning with it.
    pub output: u64,
}

impl TurnUsage {
    /// Read from an object in the protocol's names for them.
    pub(super) fn read(usage: &Value) -> Option<Self> {
        let count = |name: &str| usage.get(name).and_then(Value::as_u64);
        let (input, output) = (count("inputTokens"), count("outputTokens"));
        (input.is_some() || output.is_some()).then(|| Self {
            input: input.unwrap_or(0),
            cached: count("cachedReadTokens").unwrap_or(0),
            output: output.unwrap_or(0),
        })
    }
}

/// One thing said of a step: a tool call, by its identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepUpdate {
    /// The step's identity in the session.
    pub id: String,
    /// Its title, when this names one.
    pub title: Option<String>,
    /// Its kind, when this names one.
    pub kind: Option<ProgramStepKind>,
    /// Whether it ended, and whether it failed, when this says so.
    pub ended: Option<bool>,
}

/// A step as everything said of it so far makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Its title; what kind it is, where it was given none.
    pub title: String,
    /// Its kind.
    pub kind: ProgramStepKind,
    /// Whether it ended failed, once it ended.
    pub ended: Option<bool>,
}

/// One update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// More of what it says.
    Said(String),
    /// More of its reasoning.
    Thought(String),
    /// A step began, went on or ended.
    Step(StepUpdate),
    /// Its plan, whole: each entry and how far it is.
    Plan(Vec<(String, String)>),
    /// What it says it used: the tokens of its turn so far, and what its
    /// conversation has cost in all, each where it says.
    Usage(Option<TurnUsage>, Option<ProgramCost>),
    /// The settings of its conversation as they now are, whole.
    Settings(Vec<Setting>),
}

/// The most steps kept of one turn while they are open. **Provisional**: a
/// step that never ends would otherwise be kept without end.
const MAX_OPEN_STEPS: usize = 256;

/// The most entries read of a plan. **Provisional**.
const MAX_PLAN: usize = 64;

/// The steps open in a session, each put together from what is said of it.
#[derive(Debug, Default)]
pub(super) struct OpenSteps(BTreeMap<String, Step>);

impl OpenSteps {
    /// Take one more thing said of a step, and return the step as it now is.
    /// One that ended is let go of.
    pub(super) fn take(&mut self, update: StepUpdate) -> Step {
        let step = self.0.entry(update.id.clone()).or_insert_with(|| Step {
            title: String::new(),
            kind: ProgramStepKind::Other,
            ended: None,
        });
        if let Some(title) = update.title.filter(|title| !title.trim().is_empty()) {
            step.title = title;
        }
        if let Some(kind) = update.kind {
            step.kind = kind;
        }
        step.ended = update.ended.or(step.ended);
        let now = step.clone();
        if now.ended.is_some() || self.0.len() > MAX_OPEN_STEPS {
            self.0.remove(&update.id);
        }
        now
    }
}

fn step_kind(word: &str) -> ProgramStepKind {
    match word {
        "read" => ProgramStepKind::Read,
        "edit" => ProgramStepKind::Edit,
        "delete" => ProgramStepKind::Delete,
        "move" => ProgramStepKind::Move,
        "search" => ProgramStepKind::Search,
        "execute" => ProgramStepKind::Execute,
        "think" => ProgramStepKind::Think,
        "fetch" => ProgramStepKind::Fetch,
        _ => ProgramStepKind::Other,
    }
}

impl StepUpdate {
    /// Read from a tool call, as an update or a permission's request has it.
    pub fn read(call: &Value) -> Option<Self> {
        let text = |name: &str| call.get(name).and_then(Value::as_str);
        Some(Self {
            id: text("toolCallId")?.to_owned(),
            title: text("title").map(str::to_owned),
            kind: text("kind").map(step_kind),
            ended: match text("status") {
                Some("completed") => Some(false),
                Some("failed" | "cancelled") => Some(true),
                _ => None,
            },
        })
    }
}

impl Update {
    /// Read one `session/update`'s `update`.
    pub(super) fn read(update: &Value) -> Option<Self> {
        let text = || {
            update
                .get("content")
                .and_then(|content| content.get("text"))
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
        };
        match update.get("sessionUpdate").and_then(Value::as_str)? {
            "agent_message_chunk" => text().map(Self::Said),
            "agent_thought_chunk" => text().map(Self::Thought),
            "tool_call" | "tool_call_update" => StepUpdate::read(update).map(Self::Step),
            "plan" => Some(Self::Plan(
                update
                    .get("entries")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|entry| {
                        let of = |name: &str| entry.get(name).and_then(Value::as_str);
                        Some((
                            of("content")?.to_owned(),
                            of("status").unwrap_or("pending").to_owned(),
                        ))
                    })
                    .take(MAX_PLAN)
                    .collect(),
            )),
            // The protocol's own counts are of the context's window and of what
            // the conversation cost. What a turn used is a program's own to say,
            // in its `_meta`.
            "usage_update" => {
                let turn = update
                    .get("_meta")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|meta| meta.values())
                    .find_map(|vendor| TurnUsage::read(vendor.get("turnUsage")?));
                let cost = update.get("cost").and_then(cost);
                (turn.is_some() || cost.is_some()).then_some(Self::Usage(turn, cost))
            }
            "config_option_update" => Some(Self::Settings(settings(update))),
            _ => None,
        }
    }
}

/// An amount of money as the protocol says one.
fn cost(said: &Value) -> Option<ProgramCost> {
    let amount = said.get("amount")?.as_f64()?;
    let currency = said.get("currency")?.as_str()?;
    (amount.is_finite() && amount >= 0.0)
        .then(|| format!("{amount:.6} {currency}").parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_a_program_says_as_it_works_is_read() {
        for (update, expected) in [
            (
                json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Fixed"}}),
                Some(Update::Said("Fixed".into())),
            ),
            (
                json!({"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "hm"}}),
                Some(Update::Thought("hm".into())),
            ),
            (
                json!({"sessionUpdate": "plan", "entries": [{"content": "fix", "status": "completed"}]}),
                Some(Update::Plan(vec![("fix".into(), "completed".into())])),
            ),
            (
                json!({"sessionUpdate": "usage_update", "used": 11006, "size": 1_048_576, "_meta":
                    {"antigravity": {"turnUsage": {"inputTokens": 13172, "outputTokens": 121,
                                                   "cachedReadTokens": 8614}}}}),
                Some(Update::Usage(
                    Some(TurnUsage {
                        input: 13172,
                        cached: 8614,
                        output: 121,
                    }),
                    None,
                )),
            ),
            (
                json!({"sessionUpdate": "usage_update", "used": 5, "size": 9,
                       "cost": {"amount": 0.045, "currency": "USD"}}),
                Some(Update::Usage(None, Some("0.045 USD".parse().unwrap()))),
            ),
            (
                json!({"sessionUpdate": "config_option_update", "configOptions": [
                    {"id": "m", "category": "model", "currentValue": "b", "options": [
                        {"group": "one", "name": "One", "options": [
                            {"value": "a", "name": "A"}, {"value": "b", "name": "B"}]}]}]}),
                Some(Update::Settings(vec![Setting {
                    id: "m".into(),
                    category: "model".into(),
                    current: "b".into(),
                    options: vec![("a".into(), "A".into()), ("b".into(), "B".into())],
                }])),
            ),
            (
                json!({"sessionUpdate": "usage_update", "used": 5, "size": 9}),
                None,
            ),
            (json!({"sessionUpdate": "something_new", "x": 1}), None),
            (
                json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "image"}}),
                None,
            ),
            (json!({}), None),
        ] {
            assert_eq!(Update::read(&update), expected, "{update}");
        }
    }

    #[test]
    fn a_step_is_put_together_from_what_is_said_of_it_and_let_go_once_it_ends() {
        let mut open = OpenSteps::default();
        let take = |open: &mut OpenSteps, update: Value| {
            let Some(Update::Step(step)) = Update::read(&update) else {
                panic!("a step");
            };
            open.take(step)
        };
        let begun = take(
            &mut open,
            json!({"sessionUpdate": "tool_call", "toolCallId": "1", "title": "File calc.py",
                   "kind": "edit", "status": "pending"}),
        );
        assert_eq!((begun.kind, begun.ended), (ProgramStepKind::Edit, None));
        let ended = take(
            &mut open,
            json!({"sessionUpdate": "tool_call_update", "toolCallId": "1", "status": "failed"}),
        );
        assert_eq!(ended.title, "File calc.py");
        assert_eq!(ended.ended, Some(true));
        assert!(open.0.is_empty());
        for n in 0..(MAX_OPEN_STEPS * 2) {
            take(
                &mut open,
                json!({"sessionUpdate": "tool_call", "toolCallId": n.to_string(), "title": "t"}),
            );
        }
        assert!(open.0.len() <= MAX_OPEN_STEPS, "never without end");
    }
}

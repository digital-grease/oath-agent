//! What is left of the plan a known program runs on, as the program tells it.
//!
//! A plan is limited by windows, each of a group of models: a share of a week
//! and a share of a few hours, say. Asking takes no call of any model. What a
//! task used is what was left before it less what is left after, added up over
//! each look, so that a window that starts again part way does not hide what
//! was used of the one before. The person's own use of the plan meanwhile is
//! counted with it, since the program tells of the plan and not of a task.

use std::collections::BTreeMap;

use oath_core::Timestamp;
use serde::Deserialize;

/// One window of a plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Window {
    /// The program's identity for it.
    pub id: String,
    /// The names of the models it is of, as the program lists them.
    pub models: Vec<String>,
    /// The share of it left, from 0 to 1.
    pub left: f64,
    /// When it starts again, where that is known.
    pub until: Option<Timestamp>,
}

/// A plan's windows, as they were when asked.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    windows: Vec<Window>,
}

/// Below this share a window has nothing left worth starting on.
/// **Provisional**: a fifth of a percent, less than one short task was seen to
/// use of a week.
const SPENT: f64 = 0.002;

#[derive(Deserialize)]
struct Said {
    command: Command,
}
#[derive(Deserialize)]
struct Command {
    data: Data,
}
#[derive(Deserialize)]
struct Data {
    groups: Vec<Group>,
}
#[derive(Deserialize)]
struct Group {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    buckets: Vec<Bucket>,
}
#[derive(Deserialize)]
struct Bucket {
    id: String,
    remaining_fraction: Option<f64>,
    #[serde(default)]
    reset_time: Option<String>,
}

impl Plan {
    /// Read what the program printed when asked, or `None` for what is not a
    /// plan's windows.
    #[must_use]
    pub fn read(printed: &str) -> Option<Self> {
        let said: Said = serde_json::from_str(printed.trim()).ok()?;
        let windows: Vec<Window> = said
            .command
            .data
            .groups
            .into_iter()
            .flat_map(|group| {
                let listed = group
                    .description
                    .rsplit_once(':')
                    .map_or(group.description.as_str(), |(_, names)| names);
                let models: Vec<String> = std::iter::once(group.name.as_str())
                    .chain(listed.split(','))
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty())
                    .collect();
                group.buckets.into_iter().filter_map(move |bucket| {
                    Some(Window {
                        id: bucket.id,
                        models: models.clone(),
                        left: bucket.remaining_fraction?.clamp(0.0, 1.0),
                        until: bucket
                            .reset_time
                            .and_then(|at| Timestamp::parse_rfc3339(&at).ok()),
                    })
                })
            })
            .collect();
        (!windows.is_empty()).then_some(Self { windows })
    }

    /// The windows a task on the model called `model` is held to: those whose
    /// models it is among, or every one where that cannot be told.
    fn of<'a>(&'a self, model: Option<&'a str>) -> impl Iterator<Item = &'a Window> {
        let asked = model.map(words);
        let named = move |window: &Window| {
            asked.as_ref().is_some_and(|asked| {
                window
                    .models
                    .iter()
                    .any(|listed| words(listed).is_subset(asked))
            })
        };
        let any = self.windows.iter().any(&named);
        self.windows.iter().filter(move |w| !any || named(w))
    }

    /// Whether a window of `model`'s has run out, and when the last of those
    /// that have starts again, where that is known.
    #[must_use]
    pub fn spent(&self, model: Option<&str>) -> Option<Option<Timestamp>> {
        let out: Vec<&Window> = self.of(model).filter(|w| w.left <= SPENT).collect();
        (!out.is_empty()).then(|| out.iter().filter_map(|w| w.until).max())
    }
}

/// The words of a model's name, whichever way it is written: its plan lists
/// `Gemini Neon` where a task names `gemini-4-neon` or `gemini-4-neon-high`, so
/// a listed name is a task's where each of its words is among the task's.
fn words(name: &str) -> std::collections::BTreeSet<String> {
    name.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// What a task has used of its plan so far, look by look.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Used {
    before: BTreeMap<String, f64>,
    used: BTreeMap<String, f64>,
}

impl Used {
    /// Take one more look at the plan, for a task on the model called `model`.
    pub fn look(&mut self, plan: &Plan, model: Option<&str>) {
        for window in plan.of(model) {
            if let Some(before) = self.before.insert(window.id.clone(), window.left) {
                let gone = if window.left <= before {
                    before - window.left
                } else {
                    // It started again since: what was used of the new one.
                    1.0 - window.left
                };
                *self.used.entry(window.id.clone()).or_default() += gone;
            }
        }
    }

    /// The most it has used of any one window, in tenths of a percent; `None`
    /// before two looks.
    #[must_use]
    pub fn permille(&self) -> Option<u32> {
        self.used
            .values()
            .copied()
            .reduce(f64::max)
            // A share of one window is at most a whole one, or a few where it
            // started again.
            .map(|share| {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let permille = (share * 1_000.0).round().clamp(0.0, 1e6) as u32;
                permille
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn printed(week: f64, hours: f64) -> String {
        serde_json::json!({
            "conversation_id": "", "status": "SUCCESS",
            "command": {"name": "usage", "data": {"groups": [
                {"name": "Gemini Models",
                 "description": "Models within this group: Gemini Neon, Gemini Carbon",
                 "buckets": [
                    {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": week,
                     "reset_time": "2027-01-03T06:58:24Z"},
                    {"id": "gemini-5h", "window": "5h", "remaining_fraction": hours,
                     "reset_time": "2026-12-27T11:58:24Z"}]},
                {"name": "Claude and GPT models",
                 "description": "Models within this group: Claude Opus 5.5",
                 "buckets": [{"id": "3p-weekly", "remaining_fraction": 1, "reset_time": ""}]}]}},
        })
        .to_string()
    }

    #[test]
    fn what_a_task_used_is_the_most_of_any_window_of_its_models() {
        let mut used = Used::default();
        assert_eq!(used.permille(), None);
        used.look(
            &Plan::read(&printed(1.0, 0.9)).unwrap(),
            Some("Gemini Neon"),
        );
        assert_eq!(used.permille(), None, "one look shows nothing used");
        used.look(
            &Plan::read(&printed(0.988, 0.85)).unwrap(),
            Some("Gemini Neon"),
        );
        assert_eq!(used.permille(), Some(50));
        // The shorter window started again, and some of the new one is used.
        used.look(
            &Plan::read(&printed(0.98, 0.97)).unwrap(),
            Some("Gemini Neon"),
        );
        assert_eq!(used.permille(), Some(80));
    }

    #[test]
    fn a_plan_is_spent_for_the_models_whose_window_ran_out() {
        let plan = Plan::read(&printed(0.4, 0.0)).unwrap();
        assert_eq!(
            plan.spent(Some("Gemini Carbon")),
            Some(Timestamp::parse_rfc3339("2026-12-27T11:58:24Z").ok())
        );
        // As a task names them, before the program says what it calls them.
        assert!(plan.spent(Some("gemini-4-neon-high")).is_some());
        for named in ["Claude Opus 5.5", "claude-opus-5-5", "claude-opus-5-5-low"] {
            assert_eq!(plan.spent(Some(named)), None, "{named}");
        }
        assert!(
            plan.spent(Some("a model no group names")).is_some(),
            "not known to be another's, so held to every window"
        );
        assert!(
            Plan::read(&printed(0.4, 0.4))
                .unwrap()
                .spent(None)
                .is_none()
        );
    }

    #[test]
    fn what_is_not_a_plan_is_none() {
        for said in [
            "",
            "Gemini Models 100%",
            "{}",
            r#"{"command":{"data":{"groups":[]}}}"#,
        ] {
            assert_eq!(Plan::read(said), None, "{said}");
        }
    }
}

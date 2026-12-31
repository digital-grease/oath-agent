//! What a client says of a model call beyond its answer: that the turn waits
//! for a provider's limit, that a model declined and another answers, and what
//! a deployment does less of than it might. One wording for every client.

use std::time::Duration;

use oath_core::text::reveal;
use serde_json::Value;

use crate::dto::{CitedSource, CutBy, ProviderErrorClass, ServingNoteKind};
use crate::envelope::EventFrame;

/// A wait a turn began, as its frame says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// What it waits for, in a few words: `the rate limit of sonnet`.
    pub on: String,
    /// How long from when it began.
    pub length: Duration,
}

/// The wait `frame` says a turn began; nothing for any other frame.
#[must_use]
pub fn waiting(frame: &EventFrame) -> Option<Waiting> {
    if frame.event.as_str() != "inference.waiting" {
        return None;
    }
    let deployment = reveal(frame.data.get("deployment")?.as_str()?).into_owned();
    let class: ProviderErrorClass =
        serde_json::from_value(frame.data.get("error_class")?.clone()).ok()?;
    let until: oath_core::time::Timestamp =
        serde_json::from_value(frame.data.get("until")?.clone()).ok()?;
    Some(Waiting {
        on: match class {
            ProviderErrorClass::Overloaded => format!("room at the provider of {deployment}"),
            _ => format!("the rate limit of {deployment}"),
        },
        length: frame.recorded_at.map_or(Duration::ZERO, |began| {
            until.saturating_duration_since(began)
        }),
    })
}

/// What follows the message `frame` completes in a person's words, where the
/// provider's answer was cut off: nothing for one that was not, and for any
/// other frame. A message that does not say what cut it off was cut off at its
/// output limit.
#[must_use]
pub fn cut_off(frame: &EventFrame) -> Option<&'static str> {
    if frame.data.get("cut_off").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let by = frame
        .data
        .get("cut_by")
        .and_then(|by| serde_json::from_value::<CutBy>(by.clone()).ok())
        .unwrap_or(CutBy::OutputLimit);
    Some(by.words())
}

/// The most of a file's words shown of each thing an answer took from one, in characters.
const WORDS_SHOWN: usize = 160;

/// What an answer's `frame` says it took from files, and where, as Markdown to stand under
/// it: each file and place once, with its words there, linked where `link` gives an address
/// for one. Nothing for an answer that took nothing.
#[must_use]
pub fn sources(
    frame: &EventFrame,
    link: impl Fn(&CitedSource) -> Option<String>,
) -> Option<String> {
    let cited: Vec<CitedSource> = frame
        .data
        .get("citations")
        .and_then(|cited| serde_json::from_value(cited.clone()).ok())?;
    let mut lines: Vec<String> = Vec::new();
    for one in &cited {
        let place = one
            .place
            .as_ref()
            .map_or_else(String::new, |place| format!(" {place}"));
        let called = format!("{}{place}", one.path.as_deref().unwrap_or(&one.name));
        // A bracket would end the link's own.
        let called = called.replace(['[', ']'], "");
        // A page's is its own; no letter of it may end the link.
        let page = one
            .address
            .as_ref()
            .map(|address| address.replace('(', "%28").replace(')', "%29"));
        let called = page.or_else(|| link(one)).map_or_else(
            || called.clone(),
            |address| format!("[{called}]({address})"),
        );
        let words = one.words.as_ref().map_or_else(String::new, |words| {
            let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
            let shown: String = words.chars().take(WORDS_SHOWN).collect();
            let more = if shown.len() < words.len() { "…" } else { "" };
            format!(": \"{shown}{more}\"")
        });
        let standing = match one.found {
            Some(true) => "",
            Some(false) if one.address.is_some() => " (found by no search)",
            Some(false) => " (not found there)",
            None => " (not checked)",
        };
        let line = format!("- {called}{words}{standing}");
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    (!lines.is_empty()).then(|| format!("Taken from:\n{}", lines.join("\n")))
}

/// The files a person gave with the message or the answer in `frame`, by name: `with
/// report.pdf, notes.txt`.
#[must_use]
pub fn given(frame: &EventFrame) -> Option<String> {
    let names: Vec<String> = frame
        .data
        .get("files")?
        .as_array()?
        .iter()
        .filter_map(|file| file.get("name")?.as_str())
        .map(|name| oath_core::text::reveal(name).into_owned())
        .collect();
    (!names.is_empty()).then(|| format!("with {}", names.join(", ")))
}

/// `length` as a person reads it, a part of a second counted whole: `45s`,
/// `3m20s`, `2h05m`.
#[must_use]
pub fn length(length: Duration) -> String {
    let seconds = length.as_secs() + u64::from(length.subsec_nanos() > 0);
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3_600 => format!("{}m{:02}s", seconds / 60, seconds % 60),
        _ => format!("{}h{:02}m", seconds / 3_600, seconds / 60 % 60),
    }
}

/// `frame` in a person's words, where it is one of a model call's: nothing for
/// any other, and nothing for a refusal that ended its turn, whose end says it
/// whole.
#[must_use]
pub fn words(frame: &EventFrame) -> Option<String> {
    let field = |name: &str| {
        frame
            .data
            .get(name)
            .and_then(Value::as_str)
            .map(|text| reveal(text).into_owned())
    };
    match frame.event.as_str() {
        "inference.waiting" => {
            let waiting = waiting(frame)?;
            Some(format!(
                "waiting {} for {}",
                length(waiting.length),
                waiting.on
            ))
        }
        "inference.refused" => {
            let answered_by = field("answered_by")?;
            let category = field("category")
                .map(|category| format!(" ({category})"))
                .unwrap_or_default();
            let said = field("message")
                .filter(|said| !said.trim().is_empty())
                .map(|said| format!(": {said}"))
                .unwrap_or_default();
            Some(format!(
                "{} declined this{category}{said}\n{answered_by}, which you named for that, \
                 answers instead for the rest of the task",
                field("model").unwrap_or_else(|| "the model".to_owned()),
            ))
        }
        "inference.noted" => {
            let deployment = field("deployment")?;
            let note: ServingNoteKind =
                serde_json::from_value(frame.data.get("note")?.clone()).ok()?;
            Some(match note {
                ServingNoteKind::ReasoningNotCarried => format!(
                    "{deployment}'s server refused the reasoning a turn carries from one call to \
                     the next, so turns on it go on without until oath restarts; \
                     `oath model probe {deployment}` says more"
                ),
                ServingNoteKind::CallsAsText => format!(
                    "{deployment}'s server refused a turn's tool calls as calls, so they are \
                     written out as text on it until oath restarts; `oath model probe \
                     {deployment}` says more"
                ),
                ServingNoteKind::LongPrompt => format!(
                    "this call's prompt is over {} tokens, where {deployment} costs more for \
                     every token of it",
                    frame
                        .data
                        .get("over_input_tokens")
                        .and_then(Value::as_u64)?
                ),
                ServingNoteKind::OrdinarySpeed if frame.data["for_now"] == true => format!(
                    "{deployment}'s faster speed is at its limit, so this call was made at the \
                     ordinary one, and those after it are for a few minutes"
                ),
                ServingNoteKind::OrdinarySpeed => format!(
                    "{deployment}'s server refused a faster speed, so its calls go at the \
                     ordinary one until oath restarts"
                ),
                ServingNoteKind::SettingRefused => format!(
                    "{deployment}'s server refused `{}`, so its calls go without it until oath \
                     restarts; take it out of models.toml, or `oath model probe {deployment}` \
                     says more",
                    field("setting").unwrap_or_else(|| "a setting".to_owned())
                ),
                ServingNoteKind::RanElsewhere => format!(
                    "{deployment}'s provider said this call ran elsewhere than its \
                     `inference_geo` says"
                ),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_name::PublicEvent;
    use oath_core::time::Timestamp;
    use serde_json::json;

    fn frame(event: PublicEvent, data: Value) -> EventFrame {
        EventFrame {
            protocol: 1,
            cursor: None,
            event,
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: Some(Timestamp::UNIX_EPOCH),
            data,
        }
    }

    // What an answer took is said under it, each file and place once with its words there,
    // and whether they were found; linked where the client has an address for it, whatever
    // its name holds.
    #[test]
    fn what_an_answer_took_is_said_once_for_each_place() {
        let cited = |place: &str, page: Option<u32>, found: Option<bool>| {
            serde_json::json!({ "name": "a [b].pdf", "path": "docs/a [b].pdf", "place": place,
                "page": page, "found": found,
                "words": format!("the {} lamp", "very ".repeat(60)) })
        };
        let said = sources(
            &frame(
                PublicEvent::AssistantMessageCompleted,
                serde_json::json!({ "content": { "text": "so" }, "citations": [
                    cited("p. 5", Some(5), Some(true)),
                    cited("p. 5", Some(5), Some(true)),
                    cited("1:01", None, Some(false)),
                    cited("p. 7", Some(7), None),
                ] }),
            ),
            |cited| cited.page.map(|page| format!("file:///x#page={page}")),
        )
        .expect("it took something");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines[0], "Taken from:");
        assert_eq!(lines.len(), 4, "a place is said once: {said}");
        assert!(
            lines[1].starts_with("- [docs/a b.pdf p. 5](file:///x#page=5): \"the very"),
            "{said}"
        );
        assert!(lines[1].ends_with("…\""), "{said}");
        assert!(lines[2].starts_with("- docs/a b.pdf 1:01: "), "{said}");
        assert!(lines[2].ends_with("(not found there)"), "{said}");
        assert!(lines[3].ends_with("(not checked)"), "{said}");
        let nothing = frame(
            PublicEvent::AssistantMessageCompleted,
            serde_json::json!({ "content": { "text": "so" } }),
        );
        assert_eq!(sources(&nothing, |_| None), None);
    }

    // A wait says for what and how long, from when the host recorded it, so a
    // client's own clock does not matter.
    #[test]
    fn a_wait_says_what_for_and_how_long() {
        let until = Timestamp::UNIX_EPOCH.saturating_add(Duration::from_millis(200_500));
        let began = |class: &str| {
            frame(
                PublicEvent::InferenceWaiting,
                json!({ "deployment": "opus\u{202E}", "error_class": class, "until": until }),
            )
        };
        assert_eq!(
            words(&began("RATE_LIMIT")).unwrap(),
            "waiting 3m21s for the rate limit of opus\\u{202E}"
        );
        assert!(
            words(&began("OVERLOADED"))
                .unwrap()
                .contains("room at the provider of opus")
        );
        assert_eq!(length(Duration::from_secs(2 * 3_600 + 5 * 60)), "2h05m");
        assert_eq!(length(Duration::ZERO), "0s");
    }

    // A refusal another model answers for says who declined, why, and who
    // answers; one that ended its turn is left to the turn's end.
    #[test]
    fn a_refusal_another_answers_for_names_both() {
        let refused = |answered_by: Value| {
            frame(
                PublicEvent::InferenceRefused,
                json!({ "model": "opus", "blocked": false, "category": "cyber",
                        "message": "It may help an attack.", "answered_by": answered_by }),
            )
        };
        let said = words(&refused(json!("sonnet"))).unwrap();
        assert!(
            said.starts_with("opus declined this (cyber): It may help an attack.\nsonnet, which"),
            "{said}"
        );
        assert_eq!(words(&refused(Value::Null)), None);
    }

    #[test]
    fn a_note_says_what_is_lost_and_where_a_price_changes() {
        let noted = |note: &str, over: Value| {
            words(&frame(
                PublicEvent::InferenceNoted,
                json!({ "deployment": "box", "note": note, "over_input_tokens": over }),
            ))
        };
        assert!(
            noted("REASONING_NOT_CARRIED", Value::Null)
                .unwrap()
                .contains("oath model probe box")
        );
        assert!(
            noted("CALLS_AS_TEXT", Value::Null)
                .unwrap()
                .contains("as text")
        );
        assert!(
            noted("LONG_PROMPT", json!(272_000))
                .unwrap()
                .contains("over 272000 tokens")
        );
        assert_eq!(noted("SOMETHING_NEW", Value::Null), None);
    }
}

//! A browser the host runs for an agent, as it is recorded.
//!
//! Its pages are nobody's state: they are gone with it, and what an agent made of them is in
//! its own calls' records. This says which ran, for whom and for which pages, where each went
//! and what its pages asked of which hosts, and why it ended.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{AgentId, BrowserId, ProcessId, SessionId, TaskId};
use crate::sandbox::BrowserPages;
use crate::time::Timestamp;

/// What a verifier's check names the checks of a page by, before the page: `browser
/// localhost:3000/login`.
pub const CHECKS: &str = "browser";

/// What the host found of the checks one list of steps made of one page the agent serves.
///
/// Read with the commands run on the same task, as one that exited 0 where every check held and 1
/// where one did not, so that a verdict rests on either alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageChecks {
    /// The list of steps.
    pub operation_id: crate::ids::OperationId,
    /// The browser it was done in.
    pub browser_id: BrowserId,
    /// The page, as [`page_of`] writes it.
    pub page: String,
    /// Whether every one of them held.
    pub held: bool,
    /// When it was found.
    pub checked_at: Timestamp,
}

/// A page's address as a check names it: without its scheme, what follows its path, and a slash
/// at its end.
#[must_use]
pub fn page_of(address: &str) -> String {
    let address = address.trim();
    let address = address
        .strip_prefix("http://")
        .or_else(|| address.strip_prefix("https://"))
        .unwrap_or(address);
    let address = address.split(['?', '#']).next().unwrap_or_default();
    let address = address.trim_end_matches('/');
    match address.split_once('/') {
        Some((host, path)) => format!("{}/{path}", host.to_ascii_lowercase()),
        None => address.to_ascii_lowercase(),
    }
}

/// A step of a browser's in a few words, whatever it holds revealed: `type "hello"`,
/// `left_click ref_3`. For a person who is asked about it, and for one who watches.
#[must_use]
pub fn in_words(step: &serde_json::Value) -> String {
    use serde_json::Value;
    let Some(step) = step.as_object() else {
        return "?".to_owned();
    };
    let mut words = shown(step.get("do").and_then(Value::as_str).unwrap_or("?"));
    let mut held: Vec<_> = step.iter().filter(|(key, _)| *key != "do").collect();
    held.sort_by_key(|(key, _)| *key);
    for (key, value) in held {
        // What names a thing is said as it is, and words a page would hold as words.
        let names = matches!(
            key.as_str(),
            "ref" | "url" | "keys" | "tab" | "element" | "to_element"
        );
        if !names && !matches!(key.as_str(), "text" | "value" | "query") {
            words.push(' ');
            words.push_str(&shown(key));
        }
        words.push(' ');
        words.push_str(&match value {
            Value::String(text) if names => shown(text),
            Value::String(text) => format!("\"{}\"", shown(text)),
            other => shown(&other.to_string()),
        });
    }
    words
}

/// `words` with whatever they hold revealed, as much of them as is said of any one thing.
fn shown(words: &str) -> String {
    const MOST: usize = 200;
    let words = crate::text::reveal(words);
    match words.char_indices().nth(MOST) {
        Some((end, _)) => format!("{}...", &words[..end]),
        None => words.into_owned(),
    }
}

/// A change a page would send, as the host asks itself to send it, in a few words: `POST
/// https://example.com/posts (title "A day", token [not shown]; 312 bytes)`. For a person who is
/// asked about it, and for one who watches.
#[must_use]
pub fn sent_in_words(sent: &serde_json::Value) -> String {
    let to = shown(sent["to"].as_str().unwrap_or("?"));
    let Some(method) = sent["method"].as_str() else {
        return format!(
            "keep a line open to {to}, and could send anything through it with nobody seeing what"
        );
    };
    let fields: Vec<String> = (sent["fields"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|field| {
            let name = shown(field["name"].as_str()?);
            Some(match field["says"].as_str() {
                Some(says) => format!("{name} \"{}\"", shown(says)),
                None => format!("{name} [not shown]"),
            })
        })
        .collect();
    let mut holds = Vec::new();
    if !fields.is_empty() {
        holds.push(fields.join(", "));
    }
    holds.push(match sent["bytes"].as_u64() {
        Some(bytes) => format!("{bytes} bytes"),
        None => "too large to be told".to_owned(),
    });
    format!("{} {to} ({})", shown(method), holds.join("; "))
}

/// Why one ended. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BrowserEndReason {
    /// The work it was for is over, or its session is.
    Finished,
    /// Nobody used it for the host's idle bound.
    Idle,
    /// Another worker's was wanted and it was the one longest unused, so it made room.
    Evicted,
    /// Its process ended without being told to.
    Crashed,
    /// Its person ended it.
    Requested,
    /// Its host stopped.
    Shutdown,
    /// A host started and found it recorded running by one before it.
    HostLost,
}

/// One browser's run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BrowserRun {
    /// Its identity.
    pub id: BrowserId,
    /// The session it runs for.
    pub session_id: SessionId,
    /// The agent that works it.
    pub agent_id: AgentId,
    /// The task it was started for.
    pub task_id: TaskId,
    /// Which pages it is for.
    pub pages: BrowserPages,
    /// The site its person signed in to for it, for one of those pages, and no other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// Its process, the subject of what it may reach.
    pub process_id: ProcessId,
    /// When it started.
    pub started_at: Timestamp,
    /// When it ended, if it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
    /// Why, with when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<BrowserEndReason>,
}

impl BrowserRun {
    /// Check what its fields say of one another.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for one that ended without saying why, or the other way
    /// about, and for a site of one that is signed in to none.
    pub fn validate(&self) -> Result<(), DomainError> {
        let malformed = |field, reason| Err(DomainError::Malformed { field, reason });
        if self.ended_at.is_some() != self.end_reason.is_some() {
            return malformed("browser_run.end_reason", "one that ended says when and why");
        }
        if self.site.is_some() != (self.pages == BrowserPages::SignedIn) {
            return malformed(
                "browser_run.site",
                "one signed in to a site names it, and no other names one",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // A page is named as whoever checked it writes it, whole or short, and no other page is.
    #[test]
    fn the_checks_of_a_page_are_named_by_the_page() {
        let run = crate::process::CommandLine {
            program: CHECKS.into(),
            args: vec![page_of("http://localhost:3000/Login?next=1#top")],
        };
        for named in [
            "browser localhost:3000/Login",
            "browser http://localhost:3000/Login/",
            "  browser  LOCALHOST:3000/Login?a=b ",
        ] {
            assert!(run.is_named_by(named), "{named}");
        }
        for other in [
            "localhost:3000/Login",
            "browser localhost:3000",
            "browser localhost:3000/login",
            "browser",
            "echo browser localhost:3000/Login",
        ] {
            assert!(!run.is_named_by(other), "{other}");
        }
    }

    #[test]
    fn a_step_is_said_in_a_few_words_and_hides_nothing_it_holds() {
        for (step, said) in [
            (
                json!({ "do": "navigate", "url": "localhost:3000" }),
                "navigate localhost:3000",
            ),
            (
                json!({ "do": "type", "text": "a \u{202e}b" }),
                "type \"a \\u{202E}b\"",
            ),
            (
                json!({ "do": "left_click", "ref": "ref_3" }),
                "left_click ref_3",
            ),
            (
                json!({ "do": "left_click", "element": "button \"Delete account\"" }),
                "left_click button \"Delete account\"",
            ),
            (
                json!({ "do": "scroll", "way": "down", "amount": 5 }),
                "scroll amount 5 way \"down\"",
            ),
            (json!("no step"), "?"),
        ] {
            assert_eq!(in_words(&step), said);
        }
        let long = in_words(&json!({ "do": "type", "text": "x".repeat(500) }));
        assert_eq!(long.len(), "type \"\"".len() + 203);
    }

    // Whoever is asked about what a page would send reads what it says, and that something is kept
    // from them where it is.
    #[test]
    fn what_would_be_sent_is_said_with_what_it_holds() {
        let sent = json!({ "to": "https://a.example/posts", "method": "POST", "bytes": 40,
                           "fields": [{ "name": "title", "says": "A day" }, { "name": "token" }] });
        assert_eq!(
            sent_in_words(&sent),
            "POST https://a.example/posts (title \"A day\", token [not shown]; 40 bytes)"
        );
        let line = json!({ "to": "wss://a.example/chat" });
        assert!(sent_in_words(&line).starts_with("keep a line open to wss://a.example/chat"));
    }
}

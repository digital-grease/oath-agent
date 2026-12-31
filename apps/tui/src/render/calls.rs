//! A tool call in a person's words: what it does, and what it came to
//! (after a first real task's tool output scrolled past too fast to read).
//!
//! ```text
//!   ran cargo test -p oath-cli
//!   edited src/inventory.py:31
//!   searched for "add" in src
//! ```
//!
//! [`call_summary`] is what a call does, from its tool's name and its
//! arguments: the line shell prints it where it printed the bare tool name,
//! and the full-screen client heads each call's folded block with it.
//! [`call_outcome`] is what the call came to, from the frame that ended it:
//! its first line, cut short, for the client's head, and the whole, for
//! its block opened. The line shell goes on printing the whole of each.
//! Every value a call names is revealed, so no control reaches the
//! terminal, and cut short, so one long argument cannot fill the screen.

use oath_core::text::{reveal, reveal_keeping_lines, shell_word};
use oath_protocol::envelope::EventFrame;
use serde_json::Value;

use super::{PATCH_TOOL, changed_file};

/// How many characters of a value a summary shows before it is cut with
/// an ellipsis.
///
/// **Provisional**: a command line, a path or a query a person recognizes
/// at a glance, which leaves an 80-column line room for its outcome.
pub const SUMMARY_VALUE: usize = 60;

/// How many characters of a call's outcome its head shows.
///
/// **Provisional**, as [`SUMMARY_VALUE`]: enough for an exit status and the
/// sizes of a command's output, or the first words of an error.
pub const OUTCOME_HEAD: usize = 72;

/// What a tool call does, in a few words a person reads at a glance, from
/// its `tool.call.requested` frame; `None` for any other frame.
#[must_use]
pub fn call_summary(frame: &EventFrame) -> Option<String> {
    if frame.event.as_str() != "tool.call.requested" {
        return None;
    }
    let tool = frame.data.get("tool_name")?.as_str()?;
    // Arguments too large to carry are kept as an artifact: the call is
    // then said by its tool alone.
    let arguments: Option<Value> = frame
        .data
        .get("arguments")
        .and_then(|a| a.get("text"))
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str(text).ok());
    Some(format!(
        "{}{}",
        oath_protocol::program_words::whose(frame),
        summary(tool, arguments.as_ref(), changed_file(frame))
    ))
}

/// `text` revealed, on one line, at most `most` characters, cut with an
/// ellipsis ([`super::cut`]).
fn cut(text: &str, most: usize) -> String {
    super::cut(&reveal(text), most)
}

/// What `tool` called with `arguments` does; `changed`, the file and line a
/// patch changes.
fn summary(tool: &str, arguments: Option<&Value>, changed: Option<(String, u32)>) -> String {
    let field = |key: &str| arguments.and_then(|a| a.get(key));
    let text = |key: &str| {
        field(key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| cut(s, SUMMARY_VALUE))
    };
    let quoted = |key: &str| text(key).map(|s| format!("\"{s}\""));
    let number = |key: &str| field(key).and_then(Value::as_u64);
    let command = |key: &str| {
        field(key).and_then(Value::as_array).map(|words| {
            let line = words
                .iter()
                .filter_map(Value::as_str)
                .map(shell_word)
                .collect::<Vec<_>>()
                .join(" ");
            cut(&line, SUMMARY_VALUE)
        })
    };
    let process =
        || text("process_id").map_or_else(|| "a process".to_owned(), |id| format!("process {id}"));
    let or = |said: Option<String>, otherwise: &str| said.unwrap_or_else(|| otherwise.to_owned());
    match tool {
        "exec" => or(command("argv").map(|c| format!("ran {c}")), "ran a command"),
        "process.start" => or(
            command("argv").map(|c| format!("started {c}")),
            "started a process",
        ),
        "process.read" => format!("read {}'s output", process()),
        "process.stdin" => format!("wrote to {}", process()),
        "process.signal" => match text("signal") {
            Some(signal) => format!("sent {signal} to {}", process()),
            None => format!("signalled {}", process()),
        },
        "process.stop" => format!("stopped {}", process()),
        "process.status" => format!("checked on {}", process()),
        "process.wait" => match field("process_ids").and_then(Value::as_array).map(Vec::len) {
            Some(1) => "waited for a process".to_owned(),
            Some(n) => format!("waited for {n} processes"),
            None => "waited for processes".to_owned(),
        },
        PATCH_TOOL => patched(arguments, changed),
        "inspect.file" => {
            let path = or(text("path"), "a file");
            match (number("first_line"), number("last_line")) {
                (Some(first), Some(last)) => format!("read {path} lines {first} to {last}"),
                (Some(first), None) => format!("read {path} from line {first}"),
                (None, Some(last)) => format!("read {path} to line {last}"),
                (None, None) => format!("read {path}"),
            }
        }
        "inspect.search" => {
            let mut said = or(
                quoted("query").map(|q| format!("searched for {q}")),
                "searched",
            );
            // The folder itself, `.`, goes without saying.
            if let Some(root) = text("root").filter(|root| root != ".") {
                said.push_str(&format!(" in {root}"));
            }
            if let Some(glob) = text("glob") {
                said.push_str(&format!(" ({glob})"));
            }
            said
        }
        "web.search" => {
            let queries: Vec<String> = field("queries")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|query| format!("\"{}\"", cut(query, SUMMARY_VALUE)))
                .collect();
            if queries.is_empty() {
                "searched the web".to_owned()
            } else {
                format!("searched the web for {}", queries.join(" and "))
            }
        }
        "browser" => {
            let steps: Vec<String> = field("steps")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(oath_core::browser::in_words)
                .collect();
            let whose = text("signed_in").map_or_else(
                || "in its browser".to_owned(),
                |site| format!("in its browser, as you at {site}"),
            );
            if steps.is_empty() {
                "worked its browser".to_owned()
            } else {
                format!("{whose}: {}", cut(&steps.join(", "), SUMMARY_VALUE * 2))
            }
        }
        "browser.go" => or(
            text("url").map(|url| format!("its browser went on to {url}")),
            "its browser went on",
        ),
        "browser.do" => {
            let step = field("step").map(oath_core::browser::in_words);
            let at = text("at");
            match (step, at) {
                (Some(step), Some(at)) => {
                    format!("in its browser: {} at {at}", cut(&step, SUMMARY_VALUE))
                }
                _ => "worked its browser".to_owned(),
            }
        }
        "browser.send" => {
            let sends: Vec<String> = field("sends")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(oath_core::browser::sent_in_words)
                .collect();
            let as_whom = match (text("signed_in"), text("at")) {
                (Some(site), _) => format!("as you at {site}"),
                (None, Some(at)) => format!("from {at}"),
                (None, None) => "from its browser".to_owned(),
            };
            if sends.is_empty() {
                format!("sent something {as_whom}")
            } else {
                format!("{as_whom}: {}", cut(&sends.join(", "), SUMMARY_VALUE * 2))
            }
        }
        "browser.reach" => {
            let hosts: Vec<&str> = field("hosts")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            format!(
                "its own page asks {}",
                cut(&hosts.join(", "), SUMMARY_VALUE)
            )
        }
        "browser.trust" => or(
            text("host").map(|host| format!("trusted the certificate {host} made itself")),
            "trusted a machine of yours by its own certificate",
        ),
        "python.execute" => {
            let code = field("code").and_then(Value::as_str).unwrap_or("");
            let mut lines = code.lines().map(str::trim).filter(|line| !line.is_empty());
            match (lines.next(), lines.count()) {
                (Some(first), 0) => format!("ran Python: {}", cut(first, SUMMARY_VALUE)),
                (Some(first), more) => format!(
                    "ran Python: {} (and {more} more line{})",
                    cut(first, SUMMARY_VALUE),
                    if more == 1 { "" } else { "s" }
                ),
                (None, _) => "ran Python".to_owned(),
            }
        }
        "memory.search" => or(
            quoted("query").map(|q| format!("searched memory for {q}")),
            "searched memory",
        ),
        "memory.note" => "noted something to remember".to_owned(),
        "memory.propose" => "proposed a memory".to_owned(),
        "memory.why" => "asked memory why it holds something".to_owned(),
        tool if tool.starts_with("memory.") => "read from memory".to_owned(),
        "agents.delegate" => {
            let profile = or(text("profile"), "a child agent");
            match text("objective") {
                Some(objective) => format!("delegated to {profile}: {objective}"),
                None => format!("delegated to {profile}"),
            }
        }
        "agents.delegate_remote" => or(
            text("objective").map(|o| format!("delegated to a remote agent: {o}")),
            "delegated to a remote agent",
        ),
        "agents.join" => "waited for its child agents".to_owned(),
        "agents.message" => "sent an agent a message".to_owned(),
        "agents.cancel" => "cancelled a child agent".to_owned(),
        "agents.restart" => "restarted a child agent".to_owned(),
        "changeset.publish" => "published a child agent's changes".to_owned(),
        "artifact.search" => or(
            quoted("query").map(|q| format!("searched an artifact for {q}")),
            "searched an artifact",
        ),
        "artifact.read" => "read an artifact".to_owned(),
        "artifact.view" => {
            let of = or(text("path"), "a picture");
            if field("region").is_some() {
                format!("looked at a part of {of}")
            } else {
                format!("looked at {of}")
            }
        }
        "task.update" => "updated its task".to_owned(),
        "person.ask" => "asked you a question".to_owned(),
        "integrations.read_resource" => "read an integration's resource".to_owned(),
        "history.search" => or(
            quoted("query").map(|q| format!("searched the session's history for {q}")),
            "searched the session's history",
        ),
        tool if tool.starts_with("history.") => "read the session's history".to_owned(),
        tool if tool.starts_with("skill.") => {
            format!(
                "ran the skill {}",
                cut(&tool["skill.".len()..], SUMMARY_VALUE)
            )
        }
        // `mcp.<integration>.<tool>`, the tool's own name after its
        // integration's.
        tool if tool.starts_with("mcp.") => match tool["mcp.".len()..].split_once('.') {
            Some((integration, name)) => format!(
                "called {} on {}",
                cut(name, SUMMARY_VALUE),
                cut(integration, SUMMARY_VALUE)
            ),
            None => format!("called {}", cut(tool, SUMMARY_VALUE)),
        },
        tool => format!("called {}", cut(tool, SUMMARY_VALUE)),
    }
}

/// What a `patch` call does: the file and line it changes, or the file it
/// deletes or makes.
fn patched(arguments: Option<&Value>, changed: Option<(String, u32)>) -> String {
    if let Some((path, line)) = changed {
        return format!("edited {}:{line}", cut(&path, SUMMARY_VALUE));
    }
    let path = arguments
        .and_then(|a| a.get("path"))
        .and_then(Value::as_str)
        .map(|p| cut(p, SUMMARY_VALUE));
    let deletes = arguments
        .and_then(|a| a.get("operations"))
        .and_then(Value::as_array)
        .is_some_and(|ops| {
            ops.iter()
                .any(|op| op.get("op").and_then(Value::as_str) == Some("DELETE_FILE"))
        });
    match (path, deletes) {
        (Some(path), true) => format!("deleted {path}"),
        (Some(path), false) => format!("edited {path}"),
        (None, _) => "edited a file".to_owned(),
    }
}

/// What a tool call came to, as the frame that ended it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallOutcome {
    /// Its first line, cut to [`OUTCOME_HEAD`], for a call's head.
    pub head: String,
    /// The whole of what it returned or why it failed, its lines kept, for
    /// a call's block opened.
    pub body: String,
    /// Whether it failed, was cancelled or ended with its outcome unknown.
    pub failed: bool,
}

/// What the call `frame` ends came to: an `operation.completed`, `.failed`,
/// `.cancelled`, `.unknown` or `.resolved`; `None` for any other frame.
#[must_use]
pub fn call_outcome(frame: &EventFrame) -> Option<CallOutcome> {
    let field = |name: &str| frame.data.get(name).and_then(Value::as_str);
    let ended = |said: &str, why: Option<&str>| {
        let why = why.map(str::trim).filter(|why| !why.is_empty());
        CallOutcome {
            head: match why {
                Some(why) => cut(&format!("{said}: {why}"), OUTCOME_HEAD),
                None => said.to_owned(),
            },
            body: why
                .map(|why| reveal_keeping_lines(why).into_owned())
                .unwrap_or_default(),
            failed: true,
        }
    };
    match frame.event.as_str() {
        "operation.completed" => {
            let body = frame
                .data
                .get("observation")
                .and_then(|content| {
                    content
                        .get("text")
                        .and_then(Value::as_str)
                        .map(|text| reveal_keeping_lines(text).into_owned())
                        .or_else(|| {
                            content
                                .get("artifact_id")
                                .and_then(Value::as_str)
                                .map(|id| format!("[artifact {id}]"))
                        })
                })
                .unwrap_or_default();
            let first = body.lines().map(str::trim).find(|line| !line.is_empty());
            Some(CallOutcome {
                head: first.map_or_else(|| "done".to_owned(), |line| cut(line, OUTCOME_HEAD)),
                body,
                failed: false,
            })
        }
        // As the line shell says it: `UNKNOWN` never as a failure that
        // definitely did not happen.
        "operation.failed" => Some(match field("status").unwrap_or("FAILED") {
            "UNKNOWN" => ended("outcome unknown", field("error")),
            "CANCELLED" => ended("cancelled", field("error")),
            _ => ended("failed", field("error")),
        }),
        "operation.cancelled" => Some(ended("cancelled", field("reason"))),
        "operation.unknown" => Some(ended("outcome unknown", field("reason"))),
        "operation.resolved" => Some(CallOutcome {
            head: match field("resolution") {
                Some("HAPPENED") => "settled by you: it happened".to_owned(),
                _ => "settled by you: it did not happen".to_owned(),
            },
            body: String::new(),
            failed: false,
        }),
        _ => None,
    }
}

/// What a call came to in a few words, for the full-screen client's line:
/// `6 lines` for a file read, `1 change` for a patch, `exit 101` and the
/// lines a command printed, a failure's reason (after a call's line was found
/// to show content hashes and "range(s)").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallBrief {
    /// Its parts, each with whether it says what failed.
    pub parts: Vec<(String, bool)>,
    /// Whether the call failed: it ended failed, cancelled or with its
    /// outcome unknown, or it ran a command that exited other than 0 or
    /// was signalled.
    pub failed: bool,
}

/// What a call to `tool` that came to `outcome` came to, in a few words.
#[must_use]
pub fn call_brief(tool: &str, outcome: &CallOutcome) -> CallBrief {
    if outcome.failed {
        return CallBrief {
            parts: vec![(tidy(&outcome.head), true)],
            failed: true,
        };
    }
    // The lines beneath the head: what opening the call shows of it.
    let lines = outcome
        .body
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .count();
    let counted = |lines: usize| match lines {
        1 => "1 line".to_owned(),
        n => format!("{n} lines"),
    };
    let ok = |parts: Vec<String>| CallBrief {
        parts: parts.into_iter().map(|part| (part, false)).collect(),
        failed: false,
    };
    let head = outcome.head.as_str();
    match tool {
        "inspect.file" => {
            if let Some(size) = within_parentheses(head).and_then(|inside| inside.split(',').next())
            {
                return ok(vec![size.trim().to_owned()]);
            }
        }
        // A patch's line says the file and line it edited; its result adds
        // how many changes, or nothing.
        PATCH_TOOL => {
            let count = within_parentheses(head)
                .and_then(|inside| inside.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok());
            return ok(match count {
                Some(1) => vec!["1 change".to_owned()],
                Some(count) => vec![format!("{count} changes")],
                None => Vec::new(),
            });
        }
        "exec" => {
            let status = head.split(';').next().unwrap_or(head);
            let mut parts = Vec::new();
            let failed = if let Some((_, code)) = status.rsplit_once(" exited ") {
                parts.push((format!("exit {}", code.trim()), true));
                true
            } else if status.ends_with(" was signalled") {
                parts.push(("signalled".to_owned(), true));
                true
            } else {
                false
            };
            if status.ends_with(" succeeded") || failed {
                parts.push((
                    if lines == 0 {
                        "no output".to_owned()
                    } else {
                        counted(lines)
                    },
                    false,
                ));
                return CallBrief { parts, failed };
            }
        }
        _ => {}
    }
    let mut parts = Vec::new();
    let said = tidy(head);
    if !said.is_empty() && said != "done" {
        parts.push(said);
    }
    if lines > 0 {
        parts.push(counted(lines + 1));
    }
    ok(parts)
}

/// What stands within the first parentheses of `text`.
fn within_parentheses(text: &str) -> Option<&str> {
    let open = text.find('(')?;
    let close = open + text[open..].find(')').unwrap_or(text.len() - open);
    Some(&text[open + 1..close])
}

/// `text` without what a person never reads in a call's line: a content
/// hash, and a count's "(s)", said as one or many.
fn tidy(text: &str) -> String {
    let mut kept: Vec<String> = Vec::new();
    for part in text.split("; ") {
        if part.trim_start().starts_with("new hash") || part.trim_start().starts_with("hash ") {
            continue;
        }
        let part = match part.find(", hash ") {
            Some(at) => {
                let rest = &part[at..];
                let close = rest.find(')').map_or("", |close| &rest[close..]);
                format!("{}{close}", &part[..at])
            }
            None => part.to_owned(),
        };
        kept.push(part);
    }
    plurals(&kept.join("; "))
}

/// `text` with each count's "(s)" said as one or many: `1 file(s)` as
/// `1 file`, `2 hit(s)` as `2 hits`.
fn plurals(text: &str) -> String {
    let words: Vec<&str> = text.split(' ').collect();
    let mut out: Vec<String> = Vec::with_capacity(words.len());
    for (at, word) in words.iter().enumerate() {
        let Some(at_s) = word.find("(s)") else {
            out.push((*word).to_owned());
            continue;
        };
        let one = at > 0 && words[at - 1] == "1";
        let (stem, rest) = (&word[..at_s], &word[at_s + 3..]);
        out.push(format!("{stem}{}{rest}", if one { "" } else { "s" }));
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_protocol::event_name::PublicEvent;

    fn outcome(head: &str, body: &str, failed: bool) -> CallOutcome {
        CallOutcome {
            head: head.to_owned(),
            body: body.to_owned(),
            failed,
        }
    }

    fn brief(tool: &str, outcome: &CallOutcome) -> (Vec<(String, bool)>, bool) {
        let brief = call_brief(tool, outcome);
        (brief.parts, brief.failed)
    }

    // A call's line says what it came to in a person's words, never a content
    // hash or a count's "(s)", and a command that exited other than 0 is a
    // failed call.
    #[test]
    fn a_calls_brief_says_what_it_came_to_in_a_persons_words() {
        let read = outcome(
            "src/calc.py (6 lines, hash blake3:71dd838f568b13c5ac90…",
            "src/calc.py (6 lines, hash blake3:71dd)\n    1  def add(a, b):",
            false,
        );
        assert_eq!(
            brief("inspect.file", &read),
            (vec![("6 lines".into(), false)], false)
        );
        let patched = outcome(
            "patched src/calc.py (1 changed range(s)); new hash blake3:d68d0b37e0fce…",
            "patched src/calc.py (1 changed range(s)); new hash blake3:d68d",
            false,
        );
        assert_eq!(
            brief(PATCH_TOOL, &patched),
            (vec![("1 change".into(), false)], false)
        );
        let failing = outcome(
            "sh exited 1; 40 bytes stdout, 0 bytes stderr",
            "sh exited 1; 40 bytes stdout, 0 bytes stderr\nFAILED\npassed\n1 failed",
            false,
        );
        assert_eq!(
            brief("exec", &failing),
            (
                vec![("exit 1".into(), true), ("3 lines".into(), false)],
                true
            )
        );
        let quiet = outcome("true succeeded; 0 bytes stdout, 0 bytes stderr", "", false);
        assert_eq!(
            brief("exec", &quiet),
            (vec![("no output".into(), false)], false)
        );
        let searched = outcome(
            "2 hit(s) across 1 file(s)",
            "2 hit(s) across 1 file(s)\nsrc/a.rs:3: add\nsrc/a.rs:9: add",
            false,
        );
        assert_eq!(
            brief("inspect.search", &searched),
            (
                vec![
                    ("2 hits across 1 file".into(), false),
                    ("3 lines".into(), false)
                ],
                false
            )
        );
        let refused = outcome("failed: denied", "denied", true);
        assert_eq!(
            brief("exec", &refused),
            (vec![("failed: denied".into(), true)], true)
        );
        assert_eq!(
            brief("memory.note", &outcome("done", "", false)),
            (vec![], false)
        );
    }

    fn requested(tool: &str, arguments: &Value) -> EventFrame {
        crate::render::tests::frame(
            PublicEvent::ToolCallRequested,
            serde_json::json!({
                "operation_id": "operation_1",
                "tool_name": tool,
                "arguments": { "text": arguments.to_string() },
            }),
        )
    }

    fn said(tool: &str, arguments: Value) -> String {
        call_summary(&requested(tool, &arguments)).unwrap()
    }

    // Each call said in a few words, by what it does to what, never by its
    // tool's name alone.
    #[test]
    fn each_call_is_said_by_what_it_does_to_what() {
        assert_eq!(
            said(
                "exec",
                serde_json::json!({ "argv": ["cargo", "test", "-p", "oath cli"] })
            ),
            "ran cargo test -p 'oath cli'"
        );
        assert_eq!(
            said(
                "inspect.search",
                serde_json::json!({ "query": "add", "root": "src", "glob": "*.rs" })
            ),
            "searched for \"add\" in src (*.rs)"
        );
        assert_eq!(
            said(
                "web.search",
                serde_json::json!({ "queries": ["rust 2.0", "tokio news"] })
            ),
            "searched the web for \"rust 2.0\" and \"tokio news\""
        );
        assert_eq!(
            said(
                "browser",
                serde_json::json!({ "steps": [
                    { "do": "navigate", "url": "localhost:3000" },
                    { "do": "left_click", "ref": "ref_3" }
                ] })
            ),
            "in its browser: navigate localhost:3000, left_click ref_3"
        );
        assert_eq!(
            said(
                "browser.do",
                serde_json::json!({ "step": { "do": "key", "keys": "Enter" }, "at": "https://shop.example/" })
            ),
            "in its browser: key Enter at https://shop.example/"
        );
        assert_eq!(
            said(
                "browser",
                serde_json::json!({ "steps": [{ "do": "read_page" }], "signed_in": "club.example" })
            ),
            "in its browser, as you at club.example: read_page"
        );
        assert_eq!(
            said(
                "browser.send",
                serde_json::json!({ "at": "https://club.example/", "after": {}, "sends": [
                    { "to": "https://club.example/posts", "method": "POST",
                      "fields": [{ "name": "words", "says": "hi" }], "bytes": 8, "guarded": false }
                ], "signed_in": "club.example" })
            ),
            "as you at club.example: POST https://club.example/posts (words \"hi\"; 8 bytes)"
        );
        assert_eq!(
            said(
                "browser.reach",
                serde_json::json!({ "at": "http://localhost:3000/", "after": {},
                                    "hosts": ["cdn.example", "api.example"] })
            ),
            "its own page asks cdn.example, api.example"
        );
        assert_eq!(
            said(
                "browser.trust",
                serde_json::json!({ "host": "nas.local", "why": "x", "certificate": "AB" })
            ),
            "trusted the certificate nas.local made itself"
        );
        assert_eq!(
            said(
                "inspect.file",
                serde_json::json!({ "path": "src/lib.rs", "first_line": 3, "last_line": 9 })
            ),
            "read src/lib.rs lines 3 to 9"
        );
        assert_eq!(
            said(
                "patch",
                serde_json::json!({ "path": "src/lib.rs", "operations": [
                    { "op": "REPLACE", "first_line": 31, "last_line": 31, "content": "x" }
                ] })
            ),
            "edited src/lib.rs:31"
        );
        assert_eq!(
            said(
                "patch",
                serde_json::json!({ "path": "old.rs", "operations": [{ "op": "DELETE_FILE" }] })
            ),
            "deleted old.rs"
        );
        assert_eq!(
            said(
                "python.execute",
                serde_json::json!({ "code": "import json\n\nprint(1)\nprint(2)\n" })
            ),
            "ran Python: import json (and 2 more lines)"
        );
        assert_eq!(
            said(
                "agents.delegate",
                serde_json::json!({ "profile": "explorer", "objective": "find add" })
            ),
            "delegated to explorer: find add"
        );
        assert_eq!(
            said("mcp.tracker.get_issue", serde_json::json!({ "id": 4 })),
            "called get_issue on tracker"
        );
        assert_eq!(
            said("skill.release-notes", serde_json::json!({})),
            "ran the skill release-notes"
        );
        assert_eq!(
            said("something.new", serde_json::json!({})),
            "called something.new"
        );
    }

    // A call whose arguments are kept as an artifact, or do not read, is
    // said by its tool alone; a value is revealed, on one line, and cut.
    #[test]
    fn a_call_is_said_safely_whatever_its_arguments() {
        let kept = crate::render::tests::frame(
            PublicEvent::ToolCallRequested,
            serde_json::json!({
                "operation_id": "operation_1",
                "tool_name": "exec",
                "arguments": { "artifact_id": "artifact_1", "preview": "…" },
            }),
        );
        assert_eq!(call_summary(&kept).unwrap(), "ran a command");
        let hostile = said(
            "inspect.file",
            serde_json::json!({ "path": format!("a\u{1b}[2J\n{}", "b".repeat(200)) }),
        );
        assert!(!hostile.contains('\u{1b}'), "{hostile}");
        assert!(!hostile.contains('\n'), "{hostile}");
        assert!(hostile.ends_with('…'), "{hostile}");
        assert!(
            hostile.chars().count() <= "read ".len() + SUMMARY_VALUE,
            "{hostile}"
        );
    }

    // What a call came to: its first line for its head, the whole for its
    // block, and a failure, a cancel and an unknown outcome each said as
    // the line shell says it, never as done.
    #[test]
    fn a_calls_outcome_is_its_first_line_and_its_whole() {
        let completed = crate::render::tests::frame(
            PublicEvent::OperationCompleted,
            serde_json::json!({
                "operation_id": "operation_1",
                "observation": { "text": "\ncargo exited 101; 0 bytes stdout, 9 bytes stderr\nerror: no\n" },
            }),
        );
        let outcome = call_outcome(&completed).unwrap();
        assert_eq!(
            outcome.head,
            "cargo exited 101; 0 bytes stdout, 9 bytes stderr"
        );
        assert!(outcome.body.contains("error: no"));
        assert!(!outcome.failed);
        for (status, head) in [
            ("FAILED", "failed: denied"),
            ("CANCELLED", "cancelled: denied"),
            ("UNKNOWN", "outcome unknown: denied"),
        ] {
            let failed = crate::render::tests::frame(
                PublicEvent::OperationFailed,
                serde_json::json!({ "operation_id": "operation_1", "status": status, "error": "denied" }),
            );
            let outcome = call_outcome(&failed).unwrap();
            assert_eq!(outcome.head, head);
            assert!(outcome.failed);
        }
        let empty = crate::render::tests::frame(
            PublicEvent::OperationCompleted,
            serde_json::json!({ "operation_id": "operation_1", "observation": { "text": "" } }),
        );
        assert_eq!(call_outcome(&empty).unwrap().head, "done");
    }
}

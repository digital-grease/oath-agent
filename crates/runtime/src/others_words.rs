//! Whose words a session holds, other than its person's and the host's, for its person to weigh
//! beside what its agent asks of them.
//!
//! An agent can be talked into asking for a change by a page it read. Its person cannot see that from
//! what it asks, so they are told what others wrote that it had read by then: the latest first, by
//! where it came from, and what it read since they last wrote apart from what was there before.
//! It is read from the session's own events, a summary of them made since changing nothing of it, and
//! nothing that was read is quoted.

use std::collections::HashMap;

use oath_core::event::{ContentRef, DomainEvent, MemoryRecalled};
use oath_core::ids::OperationId;
use oath_core::text::reveal;

/// The most of each that are named. **Provisional**: a glance's worth.
const MOST: usize = 5;

/// What may have been read of a folder by whoever runs a command in it.
const LOOKS: [&str; 5] = [
    "exec",
    "process.start",
    "process.output",
    "process.wait",
    "python.execute",
];

/// What `events`, a session's, show it to have read that others wrote, in lines for its person; none
/// where nothing was. `trusted` says that they trust the folder it works in, and `came_from_elsewhere`
/// that something it was reminded of did.
pub(crate) fn held<'e>(
    events: impl Iterator<Item = &'e DomainEvent>,
    trusted: bool,
    came_from_elsewhere: &dyn Fn(&MemoryRecalled) -> bool,
) -> Vec<String> {
    let mut asked: HashMap<OperationId, (&str, serde_json::Value)> = HashMap::new();
    // Each, in the order it was read, with how often its person had written by then.
    let mut read: Vec<(usize, String)> = Vec::new();
    let mut wrote = 0usize;
    for event in events {
        match event {
            DomainEvent::UserMessageReceived(message) => {
                wrote += 1;
                for file in &message.files {
                    read.push((
                        wrote,
                        format!("the file `{}` you gave it", reveal(&file.name)),
                    ));
                }
                if message.integration_prompt.is_some() {
                    read.push((
                        wrote,
                        "what a server's prompt you asked for says".to_owned(),
                    ));
                }
            }
            DomainEvent::TurnMessageReceived(_) | DomainEvent::PersonQuestionAnswered(_) => {
                wrote += 1;
            }
            DomainEvent::BrowserNavigated(page) => {
                let host = crate::changing::host_of(&page.address);
                // What it serves itself on this computer is its own.
                let own = ["127.0.0.1", "localhost", "[::1]"]
                    .iter()
                    .any(|own| host == *own || host.starts_with(&format!("{own}:")));
                if !own && !host.is_empty() {
                    read.push((wrote, format!("a page of {host}")));
                }
            }
            DomainEvent::EgressUsed(used) if used.bytes_received > 0 => {
                let host = crate::changing::host_of(&used.host);
                read.push((wrote, format!("what a command had from {host}")));
            }
            DomainEvent::MemoryRecalled(recalled) if came_from_elsewhere(recalled) => {
                read.push((
                    wrote,
                    "something it remembers, which came from elsewhere".to_owned(),
                ));
            }
            DomainEvent::ToolCallRequested(call) => {
                let arguments = match &call.arguments {
                    ContentRef::Inline { text, .. } => serde_json::from_str(text).ok(),
                    ContentRef::Artifact { .. } => None,
                }
                .unwrap_or_default();
                asked.insert(call.operation_id, (&call.tool_name, arguments));
            }
            DomainEvent::OperationCompleted(done) => {
                let Some((tool, arguments)) = asked.get(&done.operation_id) else {
                    continue;
                };
                if let Some(whose) = whose(tool, arguments) {
                    read.push((wrote, whose));
                } else if !trusted && (!done.sources.is_empty() || LOOKS.contains(tool)) {
                    read.push((wrote, "files of a folder you have not trusted".to_owned()));
                }
            }
            _ => {}
        }
    }
    // Each once, as it was read last.
    let mut latest: Vec<(usize, String)> = Vec::new();
    for (when, what) in read.into_iter().rev() {
        if !latest.iter().any(|(_, other)| *other == what) {
            latest.push((when, what));
        }
    }
    let named = |all: Vec<&String>| -> Option<String> {
        let more = all.len().saturating_sub(MOST);
        let some: Vec<&str> = all.into_iter().take(MOST).map(String::as_str).collect();
        let more = if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        };
        (!some.is_empty()).then(|| format!("{}{more}", some.join("; ")))
    };
    let of = |since: bool| {
        named(
            (latest.iter().filter(|(when, _)| (*when == wrote) == since))
                .map(|(_, what)| what)
                .collect(),
        )
    };
    let mut lines = Vec::new();
    if let Some(since) = of(true) {
        lines.push(format!(
            "Since you last wrote, it read {since}. Any of that may have asked it for this."
        ));
    }
    if let Some(before) = of(false) {
        let begins = if lines.is_empty() {
            "Before you last wrote"
        } else {
            "Before that"
        };
        lines.push(format!("{begins}, it read {before}."));
    }
    lines
}

/// Whose words a call of `tool` gave back, where they are not the host's own observation.
fn whose(tool: &str, arguments: &serde_json::Value) -> Option<String> {
    if tool == crate::searching::TOOL {
        return Some("what a search of the web found".to_owned());
    }
    if let Some(rest) = tool.strip_prefix("mcp.") {
        let server = rest.split('.').next().unwrap_or(rest);
        return Some(format!("what `{}` answered", reveal(server)));
    }
    if tool == crate::resources::TOOL {
        let server = arguments["integration"].as_str().unwrap_or("a server");
        return Some(format!("what `{}` answered", reveal(server)));
    }
    match tool {
        crate::remote_tasks::TOOL => Some("what a remote agent answered".to_owned()),
        crate::program_tasks::TOOL => Some("what an agent program answered".to_owned()),
        "agents.join" | "agents.message" => Some("what a worker of its answered".to_owned()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::event::{
        BrowserNavigated, OperationCompleted, ToolCallRequested, UserMessageReceived,
    };

    fn said() -> DomainEvent {
        DomainEvent::UserMessageReceived(UserMessageReceived {
            content: ContentRef::inline("go").unwrap(),
            attachments: Vec::new(),
            files: Vec::new(),
            integration_prompt: None,
            integration_prompt_answer: None,
        })
    }

    fn page(address: &str) -> DomainEvent {
        DomainEvent::BrowserNavigated(BrowserNavigated {
            browser_id: oath_core::ids::BrowserId::generate(),
            tab: "1".to_owned(),
            address: address.to_owned(),
        })
    }

    fn call(tool: &str, sources: bool) -> [DomainEvent; 2] {
        let operation_id = OperationId::generate();
        let source = oath_core::context::SourceFile {
            path: "README.md".to_owned(),
            content_hash: "blake3:00".to_owned(),
        };
        [
            DomainEvent::ToolCallRequested(ToolCallRequested {
                operation_id,
                tool_name: tool.to_owned(),
                arguments: ContentRef::inline("{}").unwrap(),
                place: None,
            }),
            DomainEvent::OperationCompleted(OperationCompleted {
                operation_id,
                observation: ContentRef::inline("words").unwrap(),
                sources: sources.then_some(source).into_iter().collect(),
                evidence_authority: None,
            }),
        ]
    }

    // What was read since its person last wrote stands apart from what was there before, the latest
    // first and each once; what the agent serves itself, and what it does in a folder they trust, is
    // nobody else's.
    #[test]
    fn what_others_wrote_is_said_latest_first_and_since_they_last_wrote_apart() {
        let mut events = vec![said()];
        events.extend(call("mcp.tracker.get_issue", false));
        events.extend(call("inspect.file", true));
        events.extend([page("https://old.example/a"), said()]);
        events.extend([
            page("https://old.example/b"),
            page("http://127.0.0.1:8080/"),
        ]);
        events.push(page("https://xn--pple-43d.example/"));
        let none = |_: &MemoryRecalled| false;
        let lines = held(events.iter(), true, &none);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].starts_with("Since you last wrote, it read a page of xn--pple-43d.example"),
            "{lines:?}"
        );
        assert!(lines[0].contains("; a page of old.example."), "{lines:?}");
        assert_eq!(lines[1], "Before that, it read what `tracker` answered.");
        let untrusted = held(events.iter(), false, &none);
        assert!(
            untrusted[1].contains("files of a folder you have not trusted"),
            "{untrusted:?}"
        );
        assert!(held([said()].iter(), false, &none).is_empty());
    }
}

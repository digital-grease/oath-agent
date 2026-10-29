//! How the host's records read as an editor is shown them.
//!
//! Presentation only: nothing here decides anything the host decides. A
//! tool call's kind is an icon, a title is words, and a diff is a patch's
//! record shown as the editor shows a change.

use std::path::Path;

use oath_protocol::dto::{ApprovalAnswer, TurnOutcome};
use serde_json::Value;

use crate::rpc::RpcError;
use crate::wire::{
    PermissionOption, PermissionOptionKind, StopReason, ToolCallContent, ToolCallLocation, ToolKind,
};

/// The longest a title quotes of what a tool call names.
///
/// **Provisional.** A title is one line in an editor's list; a command or a
/// query past this is shown cut, and whole in the call's input.
const TITLE_QUOTE_CHARS: usize = 80;

/// A tool call, as a person is shown it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Described {
    /// What it does, in words.
    pub(crate) title: String,
    /// What kind of thing it does.
    pub(crate) kind: ToolKind,
    /// The files it concerns.
    pub(crate) locations: Vec<ToolCallLocation>,
}

/// Describe a call to `tool` with `arguments`, its paths read against the
/// session's folder `cwd`.
pub(crate) fn describe(tool: &str, arguments: Option<&Value>, cwd: &Path) -> Described {
    let text = |key: &str| {
        arguments
            .and_then(|a| a.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let path = text("path");
    let located = |line: Option<u64>| {
        path.iter()
            .map(|path| ToolCallLocation {
                path: absolute(cwd, path),
                line,
            })
            .collect::<Vec<_>>()
    };
    let named = |verb: &str| match &path {
        Some(path) => format!("{verb} {path}"),
        None => verb.to_owned(),
    };
    let (title, kind, locations) = match tool {
        "inspect.file" => {
            let line = arguments
                .and_then(|a| a.get("first_line"))
                .and_then(Value::as_u64);
            (named("Read"), ToolKind::Read, located(line))
        }
        "inspect.search" => (
            format!("Search for `{}`", quote(&text("query").unwrap_or_default())),
            ToolKind::Search,
            Vec::new(),
        ),
        "patch" => {
            let operations = arguments
                .and_then(|a| a.get("operations"))
                .and_then(Value::as_array);
            let first = operations.and_then(|ops| ops.first());
            let op = first
                .and_then(|op| op.get("op"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let line = first.and_then(|op| {
                op.get("first_line")
                    .or_else(|| op.get("before_line"))
                    .and_then(Value::as_u64)
            });
            let title = match op {
                "CREATE_FILE" => named("Create"),
                "DELETE_FILE" => named("Delete"),
                "RENAME" => match (
                    &path,
                    first.and_then(|op| op.get("to")).and_then(Value::as_str),
                ) {
                    (Some(from), Some(to)) => format!("Rename {from} to {to}"),
                    _ => named("Rename"),
                },
                _ => named("Edit"),
            };
            (title, ToolKind::Edit, located(line))
        }
        "exec" | "process.start" => {
            let argv: Vec<&str> = arguments
                .and_then(|a| a.get("argv"))
                .and_then(Value::as_array)
                .map(|argv| argv.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let title = if argv.is_empty() {
                "Run a command".to_owned()
            } else {
                format!("Run `{}`", quote(&argv.join(" ")))
            };
            (title, ToolKind::Execute, Vec::new())
        }
        "python.execute" => ("Run Python".to_owned(), ToolKind::Execute, Vec::new()),
        "process.stdin" | "process.signal" | "process.stop" => {
            (tool.to_owned(), ToolKind::Execute, Vec::new())
        }
        "process.read" | "process.status" | "process.wait" | "artifact.read" | "history.read"
        | "history.event" | "memory.get" | "memory.history" | "memory.as_of" | "memory.why"
        | "memory.related" => (tool.to_owned(), ToolKind::Read, Vec::new()),
        "artifact.search" | "history.search" | "memory.search" | "integrations.search_tools" => {
            match text("query") {
                Some(query) => (
                    format!("{tool} `{}`", quote(&query)),
                    ToolKind::Search,
                    Vec::new(),
                ),
                None => (tool.to_owned(), ToolKind::Search, Vec::new()),
            }
        }
        "task.update" | "memory.note" => (tool.to_owned(), ToolKind::Think, Vec::new()),
        _ => (tool.to_owned(), ToolKind::Other, Vec::new()),
    };
    Described {
        title,
        kind,
        locations,
    }
}

/// At most [`TITLE_QUOTE_CHARS`] of `text`, on one line.
fn quote(text: &str) -> String {
    let line: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if line.chars().count() > TITLE_QUOTE_CHARS {
        let mut cut: String = line.chars().take(TITLE_QUOTE_CHARS).collect();
        cut.push('…');
        cut
    } else {
        line
    }
}

/// `path` read against `cwd`, as ACP's absolute paths are.
fn absolute(cwd: &Path, path: &str) -> String {
    cwd.join(path).display().to_string()
}

/// A patch's unified diff, as the editor shows a change: one entry for
/// each run of changed lines, its old and new text, the file's path read
/// against `cwd`. Empty when `diff` holds no hunk this reads.
pub(crate) fn diffs(diff: &str, cwd: &Path) -> Vec<ToolCallContent> {
    let mut out = Vec::new();
    let mut path: Option<String> = None;
    let mut hunk: Option<(Vec<&str>, Vec<&str>)> = None;
    let mut finish = |hunk: &mut Option<(Vec<&str>, Vec<&str>)>, path: &Option<String>| {
        if let (Some((old, new)), Some(path)) = (hunk.take(), path) {
            out.push(ToolCallContent::Diff {
                path: absolute(cwd, path),
                old_text: Some(joined(&old)),
                new_text: joined(&new),
            });
        }
    };
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            finish(&mut hunk, &path);
            path = Some(rest.strip_prefix("b/").unwrap_or(rest).to_owned());
        } else if line.starts_with("--- ") && hunk.is_none() {
            // The file before; the one after names where the change is.
        } else if line.starts_with("@@") {
            finish(&mut hunk, &path);
            hunk = Some((Vec::new(), Vec::new()));
        } else if let Some((old, new)) = hunk.as_mut() {
            if let Some(kept) = line.strip_prefix(' ') {
                old.push(kept);
                new.push(kept);
            } else if let Some(removed) = line.strip_prefix('-') {
                old.push(removed);
            } else if let Some(added) = line.strip_prefix('+') {
                new.push(added);
            } else if line.is_empty() {
                old.push("");
                new.push("");
            }
        }
    }
    finish(&mut hunk, &path);
    out
}

fn joined(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    if !lines.is_empty() {
        text.push('\n');
    }
    text
}

/// Why a prompt's turn stopped, as ACP says it, from how the host recorded
/// its ending; `None` when the turn has not ended but waits.
///
/// # Errors
///
/// A turn that failed, or that its host's stop interrupted, is an error:
/// ACP's first version has no stop reason for either.
pub(crate) fn stop_reason(outcome: TurnOutcome) -> Result<Option<StopReason>, RpcError> {
    Ok(Some(match outcome {
        TurnOutcome::TaskComplete | TurnOutcome::TurnComplete => StopReason::EndTurn,
        TurnOutcome::BudgetExhausted => StopReason::MaxTurnRequests,
        TurnOutcome::Refused | TurnOutcome::PolicyBlocked => StopReason::Refusal,
        TurnOutcome::Cancelled => StopReason::Cancelled,
        TurnOutcome::Waiting => return Ok(None),
        TurnOutcome::Failed => {
            return Err(RpcError::internal(
                "the turn failed; the session's history says why",
            ));
        }
        TurnOutcome::Interrupted => {
            return Err(RpcError::internal(
                "the host stopped while the turn ran; its task continues in a new turn",
            ));
        }
    }))
}

/// The answers an editor offers its person: once, for the task, or no. A
/// standing answer is a person's act elsewhere.
pub(crate) fn options() -> Vec<PermissionOption> {
    [
        ("allow-once", "Allow once", PermissionOptionKind::AllowOnce),
        (
            "allow-task",
            "Allow for this task",
            PermissionOptionKind::AllowAlways,
        ),
        ("deny", "Deny", PermissionOptionKind::RejectOnce),
    ]
    .into_iter()
    .map(|(id, name, kind)| PermissionOption {
        option_id: id.to_owned(),
        name: name.to_owned(),
        kind,
    })
    .collect()
}

/// The answer an option the editor sends back stands for; `None` for an
/// option this adapter never offered, which answers nothing.
pub(crate) fn answer(option_id: &str) -> Option<ApprovalAnswer> {
    match option_id {
        "allow-once" => Some(ApprovalAnswer::AllowedOnce),
        "allow-task" => Some(ApprovalAnswer::AllowedTask),
        "deny" => Some(ApprovalAnswer::Denied),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // An editor answers once, for the task, or no, and an option it invents
    // answers nothing, whatever its kind.
    #[test]
    fn an_editor_is_offered_three_answers_and_none_that_outlives_the_task() {
        let offered: Vec<String> = options().into_iter().map(|o| o.option_id).collect();
        assert_eq!(offered, ["allow-once", "allow-task", "deny"]);
        assert_eq!(answer("allow-once"), Some(ApprovalAnswer::AllowedOnce));
        assert_eq!(answer("allow-task"), Some(ApprovalAnswer::AllowedTask));
        assert_eq!(answer("deny"), Some(ApprovalAnswer::Denied));
        for invented in ["allow-session", "allow-always", "allow-policy", ""] {
            assert_eq!(answer(invented), None, "{invented}");
        }
    }

    #[test]
    fn a_patch_reads_as_a_change_to_its_file() {
        let diff =
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2,2 +2,3 @@\n keep\n-old\n+new\n+more\n";
        let shown = diffs(diff, Path::new("/project"));
        assert_eq!(
            shown,
            vec![ToolCallContent::Diff {
                path: "/project/src/lib.rs".into(),
                old_text: Some("keep\nold\n".into()),
                new_text: "keep\nnew\nmore\n".into(),
            }]
        );
        assert!(diffs("not a diff", Path::new("/p")).is_empty());
    }

    #[test]
    fn a_tool_call_is_titled_and_located_by_what_it_names() {
        let read = describe(
            "inspect.file",
            Some(&serde_json::json!({ "path": "src/a.rs", "first_line": 4 })),
            Path::new("/p"),
        );
        assert_eq!(read.title, "Read src/a.rs");
        assert_eq!(read.kind, ToolKind::Read);
        assert_eq!(
            read.locations,
            vec![ToolCallLocation {
                path: "/p/src/a.rs".into(),
                line: Some(4)
            }]
        );
        let run = describe(
            "exec",
            Some(&serde_json::json!({ "argv": ["cargo", "test\nevil"] })),
            Path::new("/p"),
        );
        assert_eq!(run.title, "Run `cargo test evil`");
        assert_eq!(run.kind, ToolKind::Execute);
        let edit = describe(
            "patch",
            Some(
                &serde_json::json!({ "path": "b.rs", "operations": [{ "op": "CREATE_FILE", "content": "x" }] }),
            ),
            Path::new("/p"),
        );
        assert_eq!(edit.title, "Create b.rs");
        assert_eq!(edit.kind, ToolKind::Edit);
        assert_eq!(
            describe("mcp.issues.create", None, Path::new("/p")).kind,
            ToolKind::Other
        );
    }

    #[test]
    fn a_turn_that_waits_has_not_stopped_and_one_that_failed_is_an_error() {
        assert_eq!(stop_reason(TurnOutcome::Waiting), Ok(None));
        assert_eq!(
            stop_reason(TurnOutcome::TurnComplete),
            Ok(Some(StopReason::EndTurn))
        );
        assert_eq!(
            stop_reason(TurnOutcome::PolicyBlocked),
            Ok(Some(StopReason::Refusal))
        );
        assert!(stop_reason(TurnOutcome::Failed).is_err());
    }
}

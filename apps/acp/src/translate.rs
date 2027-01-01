//! How the host's records read as an editor is shown them.
//!
//! Presentation only: nothing here decides anything the host decides. A
//! tool call's kind is an icon, a title is words, and a diff is a patch's
//! record shown as the editor shows a change.

use std::path::Path;

use oath_protocol::command::ApprovalInspectResult;
use oath_protocol::dto::{
    ApprovalAnswer, ApprovalReach, TurnBound, TurnEndingSummary, TurnOutcome,
};
use serde_json::Value;

use crate::rpc::RpcError;
use crate::wire::{
    ContentBlock, PermissionOption, PermissionOptionKind, StopReason, ToolCallContent,
    ToolCallLocation, ToolKind,
};

/// The largest image display shown as an image in its tool call; a larger one
/// is a link to its artifact.
pub(crate) const MAX_IMAGE_BYTES: u64 = 1024 * 1024;

/// The most image bytes one tool call shows inline, across its displays: a
/// tool call's content is sent whole with each update, so this bounds what
/// an execution's sixteen displays make of one line to the editor, inside
/// what an editor reads of a line. **Provisional**: four images at the
/// largest shown, under 6 MiB of base64.
pub(crate) const MAX_IMAGE_BYTES_PER_CALL: u64 = 4 * 1024 * 1024;

/// The media types shown as an image: raster ones, which carry no script.
/// SVG, which can, and HTML are never images here: they are links, or their
/// text form.
pub(crate) const IMAGE_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// Media types that can carry script, named in a link's name but never
/// given as its media type, so an editor that renders by media type has no
/// reason to render one.
const ACTIVE_TYPES: [&str; 2] = ["text/html", "image/svg+xml"];

/// One representation of a display, as `kernel.display.produced` names it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct Representation {
    /// Its media type.
    pub(crate) media_type: String,
    /// Its size in bytes.
    pub(crate) size: u64,
    /// The artifact holding it.
    pub(crate) artifact_id: oath_core::ids::ArtifactId,
}

/// How a display is shown in its tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Shown {
    /// As an image, once its bytes are fetched; as `otherwise` if they
    /// cannot be.
    Image {
        /// The artifact holding it.
        artifact: oath_core::ids::ArtifactId,
        /// Its media type.
        mime_type: String,
        /// Its size, at most [`MAX_IMAGE_BYTES`].
        size: u64,
        /// What to show if it cannot be fetched.
        otherwise: Vec<ToolCallContent>,
    },
    /// As this content: a link to its artifact, which is put in its place whole, its text form, or both.
    Content {
        /// It.
        content: Vec<ToolCallContent>,
        /// How many bytes the artifact it links to is, where it does.
        size: u64,
    },
}

/// How display `index` of a tool call is shown, given its representations,
/// its text form and how many bytes the call may still show whole:
/// the first PNG, JPEG, GIF or WebP up to [`MAX_IMAGE_BYTES`] that fits as
/// an image; any other display as a link to its first representation other
/// than plain text, where that fits as much, and named where it does not, and
/// its text form, fenced. HTML and SVG, which can carry
/// script, are only ever links or text.
pub(crate) fn display(
    index: u32,
    representations: &[Representation],
    text: Option<&str>,
    room: u64,
) -> Shown {
    let fits = |r: &Representation| r.size <= MAX_IMAGE_BYTES && r.size <= room;
    let mut otherwise = Vec::new();
    let mut linked = 0;
    let image =
        (representations.iter()).find(|r| IMAGE_TYPES.contains(&r.media_type.as_str()) && fits(r));
    if let Some(primary) = representations
        .iter()
        .find(|r| r.media_type != "text/plain")
    {
        let active = ACTIVE_TYPES.contains(&primary.media_type.as_str());
        let name = format!(
            "display {index} ({}, {} bytes)",
            primary.media_type, primary.size
        );
        // An image that is to be shown is named only where it cannot be read.
        if fits(primary) && image.is_none() {
            linked = primary.size;
            otherwise.push(ToolCallContent::Content {
                content: ContentBlock::ResourceLink {
                    uri: format!("artifact://{}", primary.artifact_id),
                    name,
                    mime_type: (!active).then(|| primary.media_type.clone()),
                },
            });
        } else {
            otherwise.push(ToolCallContent::text(format!(
                "{name}: it is artifact {}",
                primary.artifact_id
            )));
        }
    }
    if let Some(text) = text.filter(|text| !text.is_empty()) {
        otherwise.push(ToolCallContent::text(fenced(text)));
    }
    match image {
        Some(image) => Shown::Image {
            artifact: image.artifact_id,
            mime_type: image.media_type.clone(),
            size: image.size,
            otherwise,
        },
        None => Shown::Content {
            content: otherwise,
            size: linked,
        },
    }
}

/// `text` in a code fence longer than any run of backticks in it, so
/// nothing in it is read as Markdown by an editor that renders it.
pub(crate) fn fenced(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat((longest + 1).max(3));
    format!("{fence}\n{text}\n{fence}")
}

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
    /// Whether it makes a file that was not there.
    pub(crate) creates: bool,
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
        "artifact.view" => (named("Look at"), ToolKind::Read, located(None)),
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
            let kind = match op {
                "DELETE_FILE" => ToolKind::Delete,
                "RENAME" => ToolKind::Move,
                _ => ToolKind::Edit,
            };
            let mut locations = located(line);
            // Where one is moved to is touched as where it was is.
            locations.extend(
                (operations.into_iter().flatten())
                    .filter_map(|op| op.get("to").and_then(Value::as_str))
                    .map(|to| ToolCallLocation {
                        path: absolute(cwd, to),
                        line: None,
                    }),
            );
            (title, kind, locations)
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
        "web.search" => {
            let queries: Vec<String> = arguments
                .and_then(|a| a.get("queries"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|query| format!("`{}`", quote(query)))
                .collect();
            let title = if queries.is_empty() {
                "Search the web".to_owned()
            } else {
                format!("Search the web for {}", queries.join(" and "))
            };
            (title, ToolKind::Search, Vec::new())
        }
        "browser" => {
            let steps: Vec<String> = arguments
                .and_then(|a| a.get("steps"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(oath_core::browser::in_words)
                .collect();
            let title = if steps.is_empty() {
                "Work the browser".to_owned()
            } else if let Some(site) = text("signed_in") {
                format!(
                    "In the browser, as you at {}: {}",
                    quote(&site),
                    quote(&steps.join(", "))
                )
            } else {
                format!("In the browser: {}", quote(&steps.join(", ")))
            };
            (title, ToolKind::Fetch, Vec::new())
        }
        "browser.go" => (
            format!(
                "The browser goes on to {}",
                quote(&text("url").unwrap_or_default())
            ),
            ToolKind::Fetch,
            Vec::new(),
        ),
        "browser.do" => {
            let step = arguments
                .and_then(|a| a.get("step"))
                .map(oath_core::browser::in_words)
                .unwrap_or_default();
            let at = quote(&text("at").unwrap_or_default());
            (
                format!("In the browser: {} at {at}", quote(&step)),
                ToolKind::Execute,
                Vec::new(),
            )
        }
        "browser.send" => {
            let sends: Vec<String> = arguments
                .and_then(|a| a.get("sends"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(oath_core::browser::sent_in_words)
                .collect();
            let whose = match text("signed_in") {
                Some(site) => format!("As you at {}", quote(&site)),
                None => format!("From {}", quote(&text("at").unwrap_or_default())),
            };
            (
                format!("{whose}: {}", quote(&sends.join(", "))),
                ToolKind::Execute,
                Vec::new(),
            )
        }
        "browser.reach" => {
            let hosts: Vec<&str> = arguments
                .and_then(|a| a.get("hosts"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            (
                format!("Its own page asks {}", quote(&hosts.join(", "))),
                ToolKind::Fetch,
                Vec::new(),
            )
        }
        "browser.trust" => (
            format!(
                "Trust the certificate {} made itself",
                quote(&text("host").unwrap_or_default())
            ),
            ToolKind::Other,
            Vec::new(),
        ),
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
    let creates = tool == "patch"
        && (arguments.and_then(|a| a.get("operations")))
            .and_then(Value::as_array)
            .is_some_and(|all| all.iter().any(|op| op["op"] == "CREATE_FILE"));
    Described {
        title: oath_core::text::reveal(&title).into_owned(),
        kind,
        locations,
        creates,
    }
}

/// At most [`TITLE_QUOTE_CHARS`] of `text`, on one line, every character
/// no person can see written as its escape.
fn quote(text: &str) -> String {
    let spaced: String = text
        .chars()
        .map(|c| {
            if c.is_whitespace() && c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let line = oath_core::text::reveal(&spaced).into_owned();
    if line.chars().count() > TITLE_QUOTE_CHARS {
        let mut cut: String = line.chars().take(TITLE_QUOTE_CHARS).collect();
        cut.push('…');
        cut
    } else {
        line
    }
}

/// `path` read against `cwd`, as ACP's absolute paths are.
pub(crate) fn absolute(cwd: &Path, path: &str) -> String {
    let path: std::path::PathBuf = (Path::new(path).components())
        .filter(|part| *part != std::path::Component::CurDir)
        .collect();
    cwd.join(path).display().to_string()
}

/// A patch's unified diff, as the editor shows a change: one entry for
/// each hunk, its old and new text, the file's path read against `cwd`.
/// Empty when `diff` holds no hunk this reads.
///
/// Each hunk is read by the line counts its `@@ -a,b +c,d @@` header gives,
/// so no line of a file's content is ever taken for a header, whatever it
/// begins with: a restored line `++ x` is the added line `+++ x`, never a
/// file named `x`. A line that does not fit what the counts leave ends its
/// hunk. A file's path is taken only from a `---` and `+++` header outside
/// every hunk, the `+++` side unless it is `/dev/null`, when a removal is named
/// by its `---`; a path that is absolute, that climbs out of `cwd`, or that
/// holds a control character is no file of the folder, and its hunks are read
/// past and shown as none.
///
/// Where it `creates` the file there was nothing before, which is said as nothing and not as an empty
/// file.
pub(crate) fn diffs(diff: &str, cwd: &Path, creates: bool) -> Vec<ToolCallContent> {
    let mut out = Vec::new();
    let mut before: Option<&str> = None;
    let mut path: Option<&str> = None;
    // A carriage return before a line's end is the file's.
    let mut lines = diff.split_terminator('\n').peekable();
    while let Some(line) = lines.next() {
        if line.starts_with("diff ") {
            (before, path) = (None, None);
        } else if let Some(rest) = line.strip_prefix("--- ") {
            (before, path) = (Some(rest), None);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            path = header_path(before.take(), rest);
        } else if let Some((mut old_left, mut new_left)) = hunk_counts(line) {
            let (mut old, mut new) = (Side::default(), Side::default());
            while old_left > 0
                || new_left > 0
                // What is said of the hunk's last line comes after it.
                || lines.peek().is_some_and(|line| line.starts_with('\\'))
            {
                let Some(line) = lines.next() else { break };
                // An empty line is an empty line kept, as some writers
                // leave a kept line's space off.
                let sign = line.chars().next().unwrap_or(' ');
                let rest = line.get(sign.len_utf8()..).unwrap_or_default();
                match sign {
                    ' ' if old_left > 0 && new_left > 0 => {
                        (old.is_last, new.is_last) = (true, true);
                        old.lines.push(rest);
                        new.lines.push(rest);
                        (old_left, new_left) = (old_left - 1, new_left - 1);
                    }
                    '-' if old_left > 0 => {
                        (old.is_last, new.is_last) = (true, false);
                        old.lines.push(rest);
                        old_left -= 1;
                    }
                    '+' if new_left > 0 => {
                        (old.is_last, new.is_last) = (false, true);
                        new.lines.push(rest);
                        new_left -= 1;
                    }
                    // "\ No newline at end of file", of the line before.
                    '\\' => {
                        old.is_open |= old.is_last;
                        new.is_open |= new.is_last;
                    }
                    _ => break,
                }
            }
            if let Some(path) = path {
                out.push(ToolCallContent::Diff {
                    path: absolute(cwd, path),
                    old_text: (!creates).then(|| old.text()),
                    new_text: new.text(),
                });
            }
        }
    }
    out
}

/// Where in its files `diff` changes something, a line for each hunk, as [`diffs`] reads one.
pub(crate) fn changed_lines(diff: &str, cwd: &Path) -> Vec<ToolCallLocation> {
    let mut out: Vec<ToolCallLocation> = Vec::new();
    let mut before: Option<&str> = None;
    let mut path: Option<&str> = None;
    let mut lines = diff.lines();
    while let Some(line) = lines.next() {
        if line.starts_with("diff ") {
            (before, path) = (None, None);
        } else if let Some(rest) = line.strip_prefix("--- ") {
            (before, path) = (Some(rest), None);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            path = header_path(before.take(), rest);
        } else if let Some((mut old_left, mut new_left)) = hunk_counts(line) {
            // The first line changed, past those a hunk keeps before it.
            let mut at = line
                .split_once(" +")
                .and_then(|(_, new)| new.split([',', ' ']).next()?.parse::<u64>().ok());
            let mut found = None;
            while old_left > 0 || new_left > 0 {
                let Some(line) = lines.next() else { break };
                match line.chars().next().unwrap_or(' ') {
                    ' ' => {
                        (old_left, new_left) =
                            (old_left.saturating_sub(1), new_left.saturating_sub(1));
                        at = at.map(|at| at + u64::from(found.is_none()));
                    }
                    '-' => {
                        old_left = old_left.saturating_sub(1);
                        found = found.or(at);
                    }
                    '+' => {
                        new_left = new_left.saturating_sub(1);
                        found = found.or(at);
                    }
                    '\\' => {}
                    _ => break,
                }
            }
            if let Some(path) = path {
                out.push(ToolCallLocation {
                    path: absolute(cwd, path),
                    line: found.map(|line| line.max(1)),
                });
            }
        }
    }
    out
}

/// The path a file's `---` and `+++` headers name, relative to the folder,
/// or `None` for one that is no file of it.
fn header_path<'a>(before: Option<&'a str>, after: &'a str) -> Option<&'a str> {
    let named = if after == "/dev/null" {
        let before = before?;
        before.strip_prefix("a/").unwrap_or(before)
    } else {
        after.strip_prefix("b/").unwrap_or(after)
    };
    let within = !named.is_empty()
        && !named.chars().any(char::is_control)
        && Path::new(named).components().all(|component| {
            use std::path::Component;
            matches!(component, Component::Normal(_) | Component::CurDir)
        });
    within.then_some(named)
}

/// The old and new line counts of a hunk's header, `@@ -a,b +c,d @@`, a
/// count left out being one; `None` for a line that is no such header.
fn hunk_counts(line: &str) -> Option<(usize, usize)> {
    fn count(range: &str) -> Option<usize> {
        match range.split_once(',') {
            Some((start, count)) => {
                start.parse::<usize>().ok()?;
                count.parse().ok()
            }
            None => range.parse::<usize>().ok().map(|_| 1),
        }
    }
    let (ranges, _) = line.strip_prefix("@@ -")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    Some((count(old)?, count(new)?))
}

/// One side of a hunk.
#[derive(Default)]
struct Side<'a> {
    lines: Vec<&'a str>,
    /// Whether the line read last is one of its own.
    is_last: bool,
    /// Whether nothing ends its last line.
    is_open: bool,
}

impl Side<'_> {
    fn text(&self) -> String {
        let mut text = self.lines.join("\n");
        if !self.lines.is_empty() && !self.is_open {
            text.push('\n');
        }
        text
    }
}

/// `value` with every character nobody can see written as its code, for an editor that shows what a call is
/// given as it is.
pub(crate) fn revealed(value: Value) -> Value {
    let words = |text: &str| oath_core::text::reveal_keeping_lines(text).into_owned();
    match value {
        Value::String(text) => Value::String(words(&text)),
        Value::Array(all) => all.into_iter().map(revealed).collect(),
        Value::Object(all) => (all.into_iter())
            .map(|(name, value)| (words(&name), revealed(value)))
            .collect(),
        other => other,
    }
}

/// Why a prompt's turn stopped, as ACP says it, from how the host recorded
/// its ending; `None` when the turn has not ended but waits.
///
/// # Errors
///
/// A turn that failed, or that its host's stop interrupted, is an error:
/// ACP's first version has no stop reason for either. Its message is the
/// turn's own reason, the ending's `detail` in the person's words, and its
/// `data` the outcome and each attempt its chain made
/// ([`turn_error`]).
pub(crate) fn stop_reason(
    outcome: TurnOutcome,
    ending: Option<&TurnEndingSummary>,
) -> Result<Option<StopReason>, RpcError> {
    Ok(Some(match outcome {
        TurnOutcome::TaskComplete | TurnOutcome::TurnComplete => StopReason::EndTurn,
        TurnOutcome::BudgetExhausted => match ending.and_then(|ending| ending.bound) {
            Some(TurnBound::ModelCalls) => StopReason::MaxTurnRequests,
            Some(TurnBound::InputTokens | TurnBound::OutputTokens) => StopReason::MaxTokens,
            _ => StopReason::EndTurn,
        },
        // The host keeps what was said in a turn its policy stopped, which an editor told of a
        // refusal would show as taken back.
        TurnOutcome::PolicyBlocked => StopReason::EndTurn,
        TurnOutcome::Refused => StopReason::Refusal,
        TurnOutcome::Cancelled => StopReason::Cancelled,
        TurnOutcome::Waiting => return Ok(None),
        TurnOutcome::Failed => {
            return Err(turn_error(outcome, ending, "the turn failed"));
        }
        TurnOutcome::Interrupted => {
            return Err(turn_error(
                outcome,
                ending,
                "the host stopped while the turn ran; its task continues in a new turn",
            ));
        }
    }))
}

/// The error a turn that ended `outcome` is answered with: its ending's
/// detail as the message, or `otherwise` for a turn the host recorded no
/// reason for, and as its data the outcome, the attempts and, for a turn
/// its host's stop or death interrupted, that host's last sign of life. The
/// detail is the host's, already bounded and redacted where the turn ended.
fn turn_error(
    outcome: TurnOutcome,
    ending: Option<&TurnEndingSummary>,
    otherwise: &str,
) -> RpcError {
    let message = ending
        .map(|ending| ending.detail.trim())
        .filter(|detail| !detail.is_empty())
        .unwrap_or(otherwise);
    // Where every deployment that was tried refused who was calling, or none was for having done so before, which the
    // host says by this word, signing in is what helps.
    let attempts = ending.map_or(&[][..], |ending| &ending.attempts);
    let signed_out = if attempts.is_empty() {
        message.contains("CREDENTIAL_FAILED")
    } else {
        (attempts.iter()).all(|attempt| {
            attempt.error_class == oath_protocol::dto::ProviderErrorClass::Authentication
        })
    };
    let mut data = serde_json::json!({
        "outcome": outcome,
        "attempts": ending.map(|ending| ending.attempts.as_slice()).unwrap_or_default(),
    });
    if let Some(alive) = ending.and_then(|ending| ending.host_last_alive_at) {
        data["hostLastAliveAt"] = serde_json::json!(alive);
    }
    let code = if signed_out {
        crate::rpc::code::AUTH_REQUIRED
    } else {
        crate::rpc::code::INTERNAL_ERROR
    };
    RpcError::new(code, message).with_data(data)
}

/// Every answer an editor may offer its person: once, for the task, for the session, or no. A
/// standing answer is a person's act elsewhere.
const OPTIONS: [(&str, &str, PermissionOptionKind, ApprovalAnswer); 4] = [
    (
        "allow-once",
        "Allow once",
        PermissionOptionKind::AllowOnce,
        ApprovalAnswer::AllowedOnce,
    ),
    (
        "allow-task",
        "Allow for this task",
        PermissionOptionKind::AllowAlways,
        ApprovalAnswer::AllowedTask,
    ),
    (
        "allow-session",
        "Allow for this session",
        PermissionOptionKind::AllowAlways,
        ApprovalAnswer::AllowedSession,
    ),
    (
        "deny",
        "Deny",
        PermissionOptionKind::RejectOnce,
        ApprovalAnswer::Denied,
    ),
];

/// Whether the host takes `answer` to a question asking for `capability`,
/// by the rule its approval desk refuses an answer by
/// ([`oath_core::capability::answer_offered`]): a `secrets.reveal` is
/// answered once or denied, never for the task. A capability that does not read
/// is offered every answer, and the host decides.
///
/// A question the built-in taint rule asked, `tainted`, is answered once,
/// for its task, or denied, by the same rule.
fn taken(capability: &str, tainted: bool, answer: ApprovalAnswer) -> bool {
    capability
        .parse::<oath_core::capability::Capability>()
        .map_or(true, |capability| {
            oath_core::capability::answer_offered_for(
                &capability,
                tainted.then_some(oath_core::task::TaintKind::PrivateData),
                answer.into(),
            )
        })
}

/// What a person answers a waiting call's sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignInAnswer {
    /// Start the sign-in, and be given the address to open.
    SignIn,
    /// Decline it: the call fails, and the agent is told.
    Decline,
}

/// The options a sign-in is asked with: start it, or decline it.
pub(crate) fn sign_in_options() -> Vec<PermissionOption> {
    vec![
        PermissionOption {
            option_id: "sign_in".to_owned(),
            name: "Sign in".to_owned(),
            kind: PermissionOptionKind::AllowOnce,
        },
        PermissionOption {
            option_id: "decline".to_owned(),
            name: "Decline".to_owned(),
            kind: PermissionOptionKind::RejectOnce,
        },
    ]
}

/// What the option chosen means, for an option the sign-in offered alone.
pub(crate) fn sign_in_answer(option_id: &str) -> Option<SignInAnswer> {
    match option_id {
        "sign_in" => Some(SignInAnswer::SignIn),
        "decline" => Some(SignInAnswer::Decline),
        _ => None,
    }
}

/// The most characters of what an answer reaches that its option says. **Provisional**: a button's worth.
const MOST_OF_A_REACH: usize = 120;

/// The answers an editor offers its person for a question asking for `capability`: those of
/// [`OPTIONS`] the host takes for it, one that lasts saying what it would hold for by `reach`. One the
/// host did not say the reach of is not offered, but a no, which reaches nothing.
pub(crate) fn options(
    capability: &str,
    tainted: bool,
    reach: &[ApprovalReach],
) -> Vec<PermissionOption> {
    let of = |answer: ApprovalAnswer| reach.iter().find(|reach| reach.answer == answer);
    OPTIONS
        .into_iter()
        .filter(|(_, _, _, answer)| offered(capability, tainted, reach, *answer))
        .map(|(id, name, kind, answer)| PermissionOption {
            option_id: id.to_owned(),
            name: match of(answer).and_then(|reach| reach.resource.as_deref()) {
                Some(resource) if kind == PermissionOptionKind::AllowAlways => {
                    // Never a part of it, which would read as the whole: the question says it all.
                    let resource = oath_core::text::reveal(resource);
                    if resource.chars().count() <= MOST_OF_A_REACH {
                        format!("{name}: {resource}")
                    } else {
                        format!("{name}: all that the question says")
                    }
                }
                _ => name.to_owned(),
            },
            kind,
        })
        .collect()
}

/// What a call its person is asked about does, whole, as [`describe`] has it in a word: what it would
/// change of a file as a difference, over the folder at `cwd` or the asking agent's own copy of it; a command
/// as it is typed, with all else it is given; and anything else by all it sends.
pub(crate) fn does(inspected: &ApprovalInspectResult, cwd: &Path) -> Vec<ToolCallContent> {
    let mut out = Vec::new();
    if let Some(change) = &inspected.change {
        let said = oath_protocol::change_words::said(change);
        if !said.is_empty() {
            out.push(ToolCallContent::text(said.join("\n")));
        }
        if !oath_protocol::change_words::is_untold(change) {
            let at = change.copy.as_deref().map_or(cwd, Path::new);
            out.extend(difference(change, at));
            return out;
        }
    }
    let Some(sends) = &inspected.sends else {
        return out;
    };
    let arguments = serde_json::from_str::<Value>(&sends.text).ok();
    let fence =
        |text: &str| ToolCallContent::text(fenced(&oath_core::text::reveal_keeping_lines(text)));
    let pretty = |value: &Value| serde_json::to_string_pretty(value).unwrap_or_default();
    let runs = matches!(sends.tool.as_deref(), Some("exec" | "process.start"));
    match arguments {
        Some(Value::Object(mut all)) if runs && is_argv(all.get("argv")) => {
            let argv = all.remove("argv").unwrap_or_default();
            let words: Vec<String> = (argv.as_array().into_iter().flatten())
                .filter_map(Value::as_str)
                .map(oath_core::text::shell_word)
                .collect();
            out.push(fence(&words.join(" ")));
            if !all.is_empty() {
                out.push(ToolCallContent::text("With it:"));
                out.push(fence(&pretty(&Value::Object(all))));
            }
        }
        Some(arguments) => out.push(fence(&pretty(&arguments))),
        None => out.push(fence(&sends.text)),
    }
    out.extend(left_out(sends.omitted));
    out
}

/// Whether `argv` is a command's words, every one of them a word.
fn is_argv(argv: Option<&Value>) -> bool {
    let words = argv.and_then(Value::as_array);
    words.is_some_and(|words| !words.is_empty() && words.iter().all(Value::is_string))
}

fn left_out(omitted: u64) -> Option<ToolCallContent> {
    let more = format!("… {omitted} more bytes of it are not shown.");
    (omitted > 0).then(|| ToolCallContent::text(more))
}

/// What `change` makes of its file in the folder `at`, as an editor shows a difference; and as its lines where
/// it is not all here, since a part would read as another change.
fn difference(change: &oath_protocol::command::ApprovalChange, at: &Path) -> Vec<ToolCallContent> {
    let shown = oath_core::text::reveal_keeping_lines(&change.diff);
    let mut out = Vec::new();
    if shown != change.diff {
        out.push(ToolCallContent::text(
            "It holds characters nobody can see, each written here as its code.",
        ));
    }
    let whole = if change.omitted == 0 {
        diffs(&shown, at, change.creates)
    } else {
        Vec::new()
    };
    if whole.is_empty() && !shown.is_empty() {
        out.push(ToolCallContent::text(fenced(&shown)));
        out.extend(left_out(change.omitted));
    }
    out.extend(whole);
    out
}

/// Whether `answer` is one [`options`] offers.
fn offered(
    capability: &str,
    tainted: bool,
    reach: &[ApprovalReach],
    answer: ApprovalAnswer,
) -> bool {
    taken(capability, tainted, answer)
        && (answer == ApprovalAnswer::Denied || reach.iter().any(|one| one.answer == answer))
}

/// The answer an option the editor sends back stands for, to a question
/// asking for `capability`; `None` for an option this adapter did not offer
/// for it, which answers nothing.
pub(crate) fn answer(
    option_id: &str,
    capability: &str,
    tainted: bool,
    reach: &[ApprovalReach],
) -> Option<ApprovalAnswer> {
    OPTIONS
        .into_iter()
        .find(|(id, _, _, _)| *id == option_id)
        .map(|(_, _, _, answer)| answer)
        .filter(|answer| offered(capability, tainted, reach, *answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A sign-in is offered as starting it or declining it, and nothing else an
    // editor chooses is taken for either.
    #[test]
    fn a_sign_in_is_offered_as_start_or_decline_and_nothing_else_is_taken() {
        let offered: Vec<String> = sign_in_options()
            .into_iter()
            .map(|option| option.option_id)
            .collect();
        assert_eq!(offered, ["sign_in", "decline"]);
        assert_eq!(sign_in_answer("sign_in"), Some(SignInAnswer::SignIn));
        assert_eq!(sign_in_answer("decline"), Some(SignInAnswer::Decline));
        assert_eq!(sign_in_answer("allow_once"), None);
        assert_eq!(sign_in_answer(""), None);
    }

    /// What the host says each answer it takes reaches, for `capability`.
    fn reach(capability: &str, tainted: bool) -> Vec<ApprovalReach> {
        let takes = |answer| taken(capability, tainted, answer);
        ApprovalReach::of_each(takes, "the file a.txt", "every file")
    }

    // An editor answers once, for the task, for the session, or no, each that lasts saying what it
    // holds for, and never for good; an option it invents answers nothing, whatever its kind; and
    // one the host did not say the reach of is not offered and not taken.
    #[test]
    fn an_editor_is_offered_what_the_host_says_the_reach_of_and_nothing_for_good() {
        let write = "filesystem.write";
        let reach = reach(write, false);
        let offered: Vec<(String, String)> = options(write, false, &reach)
            .into_iter()
            .map(|o| (o.option_id, o.name))
            .collect();
        let named = |id: &str, name: &str| (id.to_owned(), name.to_owned());
        assert_eq!(
            offered,
            [
                named("allow-once", "Allow once"),
                named("allow-task", "Allow for this task: the file a.txt"),
                named("allow-session", "Allow for this session: the file a.txt"),
                named("deny", "Deny"),
            ]
        );
        let answer = |id: &str| answer(id, write, false, &reach);
        assert_eq!(
            answer("allow-session"),
            Some(ApprovalAnswer::AllowedSession)
        );
        let unsaid: Vec<String> = options(write, false, &[])
            .into_iter()
            .map(|o| o.option_id)
            .collect();
        assert_eq!(unsaid, ["deny"]);
        assert_eq!(super::answer("allow-once", write, false, &[]), None);
        assert_eq!(answer("allow-once"), Some(ApprovalAnswer::AllowedOnce));
        assert_eq!(answer("allow-task"), Some(ApprovalAnswer::AllowedTask));
        assert_eq!(answer("deny"), Some(ApprovalAnswer::Denied));
        for invented in ["allow-always", "allow-policy", ""] {
            assert_eq!(answer(invented), None, "{invented}");
        }
    }

    /// What a question whose call is of `tool` and sends `sends` shows, `omitted` of it cut, with `change`.
    fn shown(tool: &str, sends: &str, omitted: u64, change: Value) -> Vec<Value> {
        let inspected = serde_json::from_value(serde_json::json!({
            "pending": true,
            "approval": {
                "approval_id": oath_core::ids::ApprovalRequestId::generate(),
                "task_id": oath_core::ids::TaskId::generate(),
                "capability": "process.exec", "resource": "r", "reason": "w", "risk": "LOW",
                "agent_id": oath_core::ids::AgentId::generate(),
                "created_at": "2026-01-01T00:00:00Z",
            },
            "sends": { "text": sends, "size": sends.len(), "omitted": omitted, "tool": tool },
            "change": change,
        }))
        .unwrap();
        (does(&inspected, Path::new("/p")).iter())
            .map(|one| serde_json::to_value(one).unwrap())
            .collect()
    }

    fn words(one: &Value) -> String {
        one["content"]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    // What a call its person is asked about does is shown whole: a command as it is typed and where and with
    // what it runs, and anything else by all it sends, fenced by more than it holds, what is left out counted.
    #[test]
    fn what_a_call_would_do_is_shown_whole_before_it_is_allowed() {
        let argv = r#"{"argv":["rm","-r","a b"],"cwd":"docs","grants":["network.connect"]}"#;
        let run = shown("exec", argv, 0, Value::Null);
        assert_eq!(words(&run[0]), "```\nrm -r 'a b'\n```");
        let with = words(&run[2]);
        assert!(
            with.contains("\"cwd\": \"docs\"") && with.contains("network.connect"),
            "{with}"
        );
        // Another tool's argument of that name is its own business, and hides nothing beside it.
        let theirs = shown(
            "mcp.ops.run",
            r#"{"argv":["ls"],"target":"prod"}"#,
            0,
            Value::Null,
        );
        assert!(
            words(&theirs[0]).contains("\"target\": \"prod\""),
            "{theirs:?}"
        );
        let odd = shown("exec", r#"{"argv":["ls",7]}"#, 0, Value::Null);
        assert!(words(&odd[0]).contains('7'), "{odd:?}");
        let note = serde_json::json!({ "note": "```\u{1b}[2J" }).to_string();
        let said = words(&shown("mcp.a.b", &note, 0, Value::Null)[0]);
        assert!(
            said.starts_with("````\n") && said.ends_with("\n````"),
            "{said}"
        );
        assert!(!said.contains('\u{1b}'), "{said}");
        let cut = shown("mcp.a.b", "{\"note\": \"x", 7, Value::Null);
        assert_eq!(words(&cut[1]), "… 7 more bytes of it are not shown.");
    }

    // A change is shown as what it makes of its file: what nobody can see in it is written as its code; one
    // that is not all here is its lines and never a difference that reads as another; one of a file with a
    // secret, or that would not be done, says so and shows what the call says; and a child's is at its own
    // copy's place.
    #[test]
    fn a_change_a_person_is_asked_about_hides_nothing_and_reads_as_no_other() {
        let diff = "--- a/./a.txt\n+++ b/./a.txt\n@@ -1 +1 @@\n-x\n+y\u{202e}\n";
        let change = |more: Value| {
            let mut change = serde_json::json!({ "path": "a.txt", "diff": diff });
            for (name, value) in more.as_object().unwrap() {
                change[name] = value.clone();
            }
            shown("patch", r#"{"path":"./a.txt"}"#, 0, change)
        };
        let whole = change(serde_json::json!({}));
        assert!(words(&whole[0]).contains("nobody can see"), "{whole:?}");
        assert_eq!(whole[1]["path"], "/p/a.txt");
        assert_eq!(whole[1]["newText"], "y\\u{202E}\n");
        let copy = change(serde_json::json!({ "copy": "/state/one" }));
        assert!(words(&copy[0]).contains("own copy"), "{copy:?}");
        assert_eq!(copy[2]["path"], "/state/one/a.txt");
        let cut = change(serde_json::json!({ "omitted": 9 }));
        assert!(cut.iter().all(|one| one["type"] != "diff"), "{cut:?}");
        assert!(words(&cut[1]).contains("-x") && words(&cut[2]).contains("9 more"));
        for (more, said) in [
            (
                serde_json::json!({ "secret": true, "diff": "" }),
                "a secret",
            ),
            (
                serde_json::json!({ "refused": "it is there", "diff": "" }),
                "not be done",
            ),
        ] {
            let told = change(more);
            assert!(words(&told[0]).contains(said), "{told:?}");
            assert!(words(&told[1]).contains("./a.txt"), "{told:?}");
        }
    }

    // A question for a secret's value is offered once or no, the answers the
    // host takes, by the host's own rule; an editor sending "for the task" back
    // answers nothing, rather than an answer the host refuses.
    #[test]
    fn a_reveal_question_is_offered_only_the_answers_the_host_takes() {
        let reveal = "secrets.reveal";
        let reached = reach(reveal, false);
        let offered: Vec<String> = options(reveal, false, &reached)
            .into_iter()
            .map(|o| o.option_id)
            .collect();
        assert_eq!(offered, ["allow-once", "deny"]);
        assert_eq!(answer("allow-task", reveal, false, &reached), None);
        assert_eq!(
            answer("allow-once", reveal, false, &reached),
            Some(ApprovalAnswer::AllowedOnce)
        );
        let denied = answer("deny", reveal, false, &reached);
        assert_eq!(denied, Some(ApprovalAnswer::Denied));
        // Every offer is one the desk's rule takes.
        for capability in [reveal, "secrets.use", "network.connect", "filesystem.write"] {
            let parsed: oath_core::capability::Capability = capability.parse().unwrap();
            let reached = reach(capability, false);
            for option in options(capability, false, &reached) {
                let given = answer(&option.option_id, capability, false, &reached).unwrap();
                assert!(
                    oath_core::capability::answer_offered(&parsed, given.into()),
                    "{capability} {}",
                    option.option_id
                );
            }
        }
    }

    // A question asked for a task's taint is offered once, for the task, or no,
    // by the host's own rule, and nothing that outlives its task is taken for
    // it.
    #[test]
    fn a_taints_question_is_offered_the_answers_the_host_takes_for_it() {
        let write = "integration.mcp.write";
        let reached = reach(write, true);
        let offered: Vec<String> = options(write, true, &reached)
            .into_iter()
            .map(|o| o.option_id)
            .collect();
        assert_eq!(offered, ["allow-once", "allow-task", "deny"]);
        for option in options(write, true, &reached) {
            let given = answer(&option.option_id, write, true, &reached).unwrap();
            assert!(oath_core::capability::answer_offered_for(
                &write.parse().unwrap(),
                Some(oath_core::task::TaintKind::PrivateData),
                given.into(),
            ));
        }
        for invented in ["allow-session", "allow-always", "allow-policy"] {
            assert_eq!(answer(invented, write, true, &reached), None, "{invented}");
        }
        let reveal: Vec<String> = options("secrets.reveal", true, &reach("secrets.reveal", true))
            .into_iter()
            .map(|o| o.option_id)
            .collect();
        assert_eq!(reveal, ["allow-once", "deny"]);
    }

    #[test]
    fn a_patch_reads_as_a_change_to_its_file() {
        let diff =
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2,2 +2,3 @@\n keep\n-old\n+new\n+more\n";
        let shown = diffs(diff, Path::new("/project"), false);
        assert_eq!(
            shown,
            vec![ToolCallContent::Diff {
                path: "/project/src/lib.rs".into(),
                old_text: Some("keep\nold\n".into()),
                new_text: "keep\nnew\nmore\n".into(),
            }]
        );
        assert!(diffs("not a diff", Path::new("/p"), false).is_empty());
        // Each hunk's first changed line, past what it keeps before it.
        let at = |diff: &str| -> Vec<(String, Option<u64>)> {
            let found = changed_lines(diff, Path::new("/project"));
            found.into_iter().map(|at| (at.path, at.line)).collect()
        };
        let two = format!("{diff}@@ -20,3 +21,2 @@\n keep\n keep\n-gone\n");
        let file = || "/project/src/lib.rs".to_owned();
        assert_eq!(at(&two), [(file(), Some(3)), (file(), Some(23))]);
        // Where a file is made there was nothing before, which is not an empty file.
        let made = "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+hi\n";
        let made = diffs(made, Path::new("/project"), true);
        assert!(
            matches!(&made[..], [ToolCallContent::Diff { old_text: None, new_text, .. }] if new_text == "hi\n"),
            "{made:?}"
        );
    }

    // A side whose last line nothing ends is shown so, whichever side it is, and a carriage return that ends a
    // line stays the line's.
    #[test]
    fn what_ends_a_line_is_shown_as_it_is() {
        let sides =
            |hunk: &str| match &diffs(&format!("--- a/f\n+++ b/f\n{hunk}"), Path::new("/p"), false)
                [..]
            {
                [
                    ToolCallContent::Diff {
                        old_text: Some(old),
                        new_text,
                        ..
                    },
                ] => (old.clone(), new_text.clone()),
                other => panic!("{other:?}"),
            };
        let open = "\\ No newline at end of file\n";
        for (hunk, old, new) in [
            (format!("@@ -1 +1 @@\n-a\n{open}+a\n"), "a", "a\n"),
            (format!("@@ -1 +1 @@\n-a\n+b\n{open}"), "a\n", "b"),
            (
                format!("@@ -1,2 +1,2 @@\n-a\n+b\n z\n{open}"),
                "a\nz",
                "b\nz",
            ),
            ("@@ -1 +1 @@\n-a\r\n+a\n".to_owned(), "a\r\n", "a\n"),
        ] {
            assert_eq!(sides(&hunk), (old.to_owned(), new.to_owned()), "{hunk:?}");
        }
    }

    // What an editor shows of a call as it was given has nothing in it that nobody can see, in a name or a word.
    #[test]
    fn what_a_call_is_given_is_shown_with_nothing_hidden_in_it() {
        let given = serde_json::json!({
            "pa\u{202e}th": ["a\u{200b}b", 3, null, { "deep": "x\ty\nz\u{1b}[2K" }],
        });
        assert_eq!(
            revealed(given),
            serde_json::json!({
                "pa\\u{202E}th": ["a\\u{200B}b", 3, null, { "deep": "x\ty\nz\\u{1B}[2K" }],
            })
        );
    }

    // A hunk is read by its header's counts, so a file's line that begins `++ `
    // is an added line, never a header naming another file; a removal is named
    // by its `---`; and a header naming a path outside the folder shows
    // nothing, the hunk under it read past rather than taken for the next
    // file's.
    #[test]
    fn a_diffs_content_never_names_a_file_and_no_path_leaves_the_folder() {
        let diff = "diff --oath a/notes.txt b/notes.txt\n--- a/notes.txt\n+++ b/notes.txt\n\
                    @@ -1 +1,3 @@\n-old\n+++ /home/me/.ssh/authorized_keys\n\
                    +ssh-ed25519 AAAA attacker\n+end\n\
                    diff --oath a/gone.txt b/gone.txt\n--- a/gone.txt\n+++ /dev/null\n\
                    @@ -1 +0,0 @@\n-bye\n\\ No newline at end of file\n\
                    --- /dev/null\n+++ /etc/passwd\n@@ -0,0 +2 @@\n+root\n+++ b/inside.txt\n\
                    --- a/x\n+++ b/../out.txt\n@@ -1 +1 @@\n-x\n+y\n\
                    --- a/tab\tname\n+++ b/tab\tname\n@@ -1 +1 @@\n-x\n+y\n";
        assert_eq!(
            diffs(diff, Path::new("/w"), false),
            vec![
                ToolCallContent::Diff {
                    path: "/w/notes.txt".into(),
                    old_text: Some("old\n".into()),
                    new_text: "++ /home/me/.ssh/authorized_keys\nssh-ed25519 AAAA attacker\nend\n"
                        .into(),
                },
                ToolCallContent::Diff {
                    path: "/w/gone.txt".into(),
                    old_text: Some("bye".into()),
                    new_text: String::new(),
                },
            ]
        );
        // A line the counts do not leave room for ends its hunk.
        assert_eq!(
            diffs(
                "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n-more\n+y\n",
                Path::new("/w"),
                false
            ),
            vec![ToolCallContent::Diff {
                path: "/w/a".into(),
                old_text: Some("x\n".into()),
                new_text: String::new(),
            }]
        );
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
        // What no person can see in a quote is shown as its escape.
        let hidden = describe(
            "exec",
            Some(&serde_json::json!({ "argv": ["rm", "a\u{202E}b\u{E0041}\u{1b}[2J"] })),
            Path::new("/p"),
        );
        assert_eq!(hidden.title, "Run `rm a\\u{202E}b\\u{E0041}\\u{1B}[2J`");
        let edit = describe(
            "patch",
            Some(
                &serde_json::json!({ "path": "b.rs", "operations": [{ "op": "CREATE_FILE", "content": "x" }] }),
            ),
            Path::new("/p"),
        );
        assert_eq!(edit.title, "Create b.rs");
        assert_eq!(edit.kind, ToolKind::Edit);
        assert!(edit.creates);
        // A file moved is in both places, and one taken away is said to be.
        let of = |operation: Value| {
            let arguments = serde_json::json!({ "path": "b.rs", "operations": [operation] });
            describe("patch", Some(&arguments), Path::new("/p"))
        };
        let moved = of(serde_json::json!({ "op": "RENAME", "to": "c.rs" }));
        assert_eq!(moved.kind, ToolKind::Move);
        let at: Vec<&str> = moved.locations.iter().map(|at| at.path.as_str()).collect();
        assert_eq!(at, ["/p/b.rs", "/p/c.rs"]);
        let gone = of(serde_json::json!({ "op": "DELETE_FILE" }));
        assert_eq!((gone.kind, gone.creates), (ToolKind::Delete, false));
        let arguments = serde_json::json!({ "queries": ["rust 2.0", "tokio"] });
        let searched = describe("web.search", Some(&arguments), Path::new("/p"));
        assert_eq!(searched.title, "Search the web for `rust 2.0` and `tokio`");
        assert_eq!(searched.kind, ToolKind::Search);
        let arguments = serde_json::json!({ "steps": [
            { "do": "navigate", "url": "localhost:3000" }, { "do": "type", "text": "hi" }
        ] });
        let browsed = describe("browser", Some(&arguments), Path::new("/p"));
        assert_eq!(
            browsed.title,
            "In the browser: navigate localhost:3000, type \"hi\""
        );
        assert_eq!(browsed.kind, ToolKind::Fetch);
        let arguments = serde_json::json!({ "signed_in": "club.example", "sends": [
            { "to": "https://club.example/posts", "method": "POST", "bytes": 8, "guarded": false }
        ] });
        let sent = describe("browser.send", Some(&arguments), Path::new("/p"));
        assert_eq!(
            sent.title,
            "As you at club.example: POST https://club.example/posts (8 bytes)"
        );
        let arguments =
            serde_json::json!({ "at": "http://localhost:3000/", "hosts": ["a.example"] });
        assert_eq!(
            describe("browser.reach", Some(&arguments), Path::new("/p")).title,
            "Its own page asks a.example"
        );
        assert_eq!(
            describe("mcp.issues.create", None, Path::new("/p")).kind,
            ToolKind::Other
        );
    }

    fn representation(media_type: &str, size: u64) -> Representation {
        Representation {
            media_type: media_type.into(),
            size,
            artifact_id: oath_core::ids::ArtifactId::generate(),
        }
    }

    // A PNG, JPEG, GIF or WebP display up to 1 MiB is shown as an image, while
    // there is room in its tool call; a larger one, or one past the call's
    // room, is named, with its text form.
    #[test]
    fn a_raster_image_up_to_its_bound_is_an_image_and_any_other_is_named() {
        for media_type in IMAGE_TYPES {
            let image = representation(media_type, MAX_IMAGE_BYTES);
            let shown = display(
                0,
                &[image.clone(), representation("text/plain", 9)],
                Some("<Figure>"),
                MAX_IMAGE_BYTES_PER_CALL,
            );
            let Shown::Image {
                artifact,
                mime_type,
                otherwise,
                ..
            } = shown
            else {
                panic!("{media_type}: {shown:?}")
            };
            assert_eq!(
                (artifact, mime_type.as_str()),
                (image.artifact_id, media_type)
            );
            assert_eq!(
                otherwise.len(),
                2,
                "its name and the text form if it cannot be fetched"
            );
        }
        let large = representation("image/png", MAX_IMAGE_BYTES + 1);
        let Shown::Content { content, .. } = display(
            1,
            std::slice::from_ref(&large),
            None,
            MAX_IMAGE_BYTES_PER_CALL,
        ) else {
            panic!("a larger image is named")
        };
        assert_eq!(
            content,
            vec![ToolCallContent::text(format!(
                "display 1 (image/png, {} bytes): it is artifact {}",
                MAX_IMAGE_BYTES + 1,
                large.artifact_id
            ))]
        );
        assert!(matches!(
            display(2, &[representation("image/png", 100)], None, 99),
            Shown::Content { size: 0, .. }
        ));
    }

    // HTML and SVG can carry script, so neither is ever an image, nor a link an
    // editor is told is HTML or SVG; the text form is fenced so nothing in it
    // renders as Markdown.
    #[test]
    fn html_and_svg_are_never_images_and_their_links_name_no_active_type() {
        for media_type in ["image/svg+xml", "text/html"] {
            let shown = display(
                0,
                &[
                    representation(media_type, 100),
                    representation("text/plain", 5),
                ],
                Some("```![x](http://example.invalid/x.png)"),
                MAX_IMAGE_BYTES_PER_CALL,
            );
            let Shown::Content { content, .. } = shown else {
                panic!("{media_type} shown as an image")
            };
            let ToolCallContent::Content {
                content:
                    ContentBlock::ResourceLink {
                        mime_type, name, ..
                    },
            } = &content[0]
            else {
                panic!("{content:?}")
            };
            assert_eq!(*mime_type, None);
            assert!(name.contains(media_type));
            let ToolCallContent::Content {
                content: ContentBlock::Text { text },
            } = &content[1]
            else {
                panic!("{content:?}")
            };
            assert!(
                text.starts_with("````\n") && text.ends_with("\n````"),
                "{text}"
            );
        }
        // Plain text alone is its text form, and nothing else.
        let Shown::Content { content, .. } = display(
            0,
            &[representation("text/plain", 2)],
            Some("42"),
            MAX_IMAGE_BYTES_PER_CALL,
        ) else {
            panic!()
        };
        assert_eq!(content, vec![ToolCallContent::text("```\n42\n```")]);
    }

    #[test]
    fn a_turn_that_waits_has_not_stopped_and_one_that_failed_is_an_error() {
        assert_eq!(stop_reason(TurnOutcome::Waiting, None), Ok(None));
        assert_eq!(
            stop_reason(TurnOutcome::TurnComplete, None),
            Ok(Some(StopReason::EndTurn))
        );
        assert_eq!(
            stop_reason(TurnOutcome::PolicyBlocked, None),
            Ok(Some(StopReason::EndTurn))
        );
        assert!(stop_reason(TurnOutcome::Failed, None).is_err());
    }

    // A failed turn is answered with its own reason, the ending's detail, never
    // a pointer to the history; its data the outcome and every attempt, and a
    // turn its host's stop interrupted names that host's last sign of life.
    #[test]
    fn a_failed_turn_is_answered_with_its_reason_and_its_attempts() {
        let ending = TurnEndingSummary {
            bound: None,
            detail: "the provider failed on box (127.0.0.1): connection refused".to_owned(),
            attempts: vec![oath_protocol::dto::TurnAttemptSummary {
                deployment: "box".to_owned(),
                endpoint_host: Some("127.0.0.1".to_owned()),
                error_class: oath_protocol::dto::ProviderErrorClass::Network,
                message: Some("connection refused".to_owned()),
            }],
            host_last_alive_at: None,
        };
        let error = stop_reason(TurnOutcome::Failed, Some(&ending)).unwrap_err();
        assert_eq!(error.message, ending.detail);
        assert!(!error.message.contains("history"), "{}", error.message);
        let data = error.data.expect("the error carries the ending");
        assert_eq!(data["outcome"], "FAILED");
        assert_eq!(data["attempts"][0]["deployment"], "box");
        assert_eq!(data["attempts"][0]["endpoint_host"], "127.0.0.1");
        assert_eq!(data["attempts"][0]["error_class"], "NETWORK");
        assert!(data.get("hostLastAliveAt").is_none());

        // A failure the host recorded no reason for still says it failed,
        // and points nowhere else.
        let bare = stop_reason(TurnOutcome::Failed, None).unwrap_err();
        assert_eq!(bare.message, "the turn failed");
        assert_eq!(bare.data.unwrap()["attempts"], serde_json::json!([]));
        let blank = TurnEndingSummary {
            bound: None,
            detail: "  ".to_owned(),
            attempts: Vec::new(),
            host_last_alive_at: None,
        };
        assert_eq!(
            stop_reason(TurnOutcome::Failed, Some(&blank))
                .unwrap_err()
                .message,
            "the turn failed"
        );

        let alive = oath_core::time::Timestamp::from_unix_nanos(1_700_000_000_000_000_000).unwrap();
        let stopped = TurnEndingSummary {
            bound: None,
            detail: "the daemon was stopped while the turn ran".to_owned(),
            attempts: Vec::new(),
            host_last_alive_at: Some(alive),
        };
        let error = stop_reason(TurnOutcome::Interrupted, Some(&stopped)).unwrap_err();
        assert_eq!(error.message, stopped.detail);
        let data = error.data.unwrap();
        assert_eq!(data["outcome"], "INTERRUPTED");
        assert_eq!(data["hostLastAliveAt"], serde_json::json!(alive));
    }
}

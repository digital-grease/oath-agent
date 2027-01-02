//! Undo in an editor: the commands it offers, what `/undo` and `/redo` read as,
//! the plan as a permission request puts it, and the restore as a tool call
//! shows it.
//!
//! `/undo`, `/undo <turn>`, `/undo before <turn>` and `/redo`, typed as a
//! prompt, are taken as the command and never sent as the person's words.
//! The plan is the host's (`session.undo` without a digest, which changes
//! nothing), put to the editor whole: what it undoes and where the
//! conversation goes back to, every path with what it does and why, what it
//! leaves, what the archive ends and what still runs, and what it cannot
//! undo, with "Restore" and "Cancel". "Restore" makes that plan at its
//! digest, and nothing else does; the host refuses it if the folder changed
//! since. The restore is then shown as a tool call whose content is each
//! restored text file's difference, as a patch is shown.
//!
//! **Every path and line revealed.** Every path, link target, note, reason,
//! tool, capability and line of a difference the editor is sent is written
//! as `oath_core::text::reveal` writes it, the plan fenced so nothing in a path
//! is read as Markdown.
//!
//! **The difference shown is the plan's.** The plan the person chose is the
//! one the host made, at its digest, which covers each path's entry now and
//! the entry it is given, so the difference it carries (`diff`) is the
//! difference of what was written. `workspace.restored`'s artifact holds
//! the same; reading it would need this connection attached to the session
//! whose event names it, which for a redo is the original, not the session
//! the editor works in.

use std::path::Path;

use oath_core::text::{reveal, reveal_keeping_lines};
use oath_protocol::dto::{
    ArchiveEnding, RestoreDisposition, RestoreOutcome, RestorePlan, RestoreState, UndoTarget,
};

use crate::rpc::RpcError;
use crate::wire::{
    AvailableCommand, CommandInput, PermissionOption, PermissionOptionKind, ToolCallContent,
    ToolCallStatus,
};

/// An undo command an editor's person typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `/undo`, or `/undo <turn>`: undo a turn and every later one; with
    /// none named, the newest no restore undid.
    Undo(Option<String>),
    /// `/undo before <turn>`: go back to before it.
    Before(String),
    /// `/redo`: redo the latest undo the session continues.
    Redo,
}

/// What a prompt's words read as: an undo command, words that start as one
/// and do not read as one, refused rather than sent, or `None` for words
/// that are the person's to send.
pub(crate) fn command(text: &str) -> Option<Result<Command, RpcError>> {
    let text = text.trim();
    let after = |name: &str| -> Option<&str> { after(text, name) };
    if let Some(rest) = after("/redo") {
        return Some(if rest.is_empty() {
            Ok(Command::Redo)
        } else {
            Err(RpcError::invalid_params(
                "/redo takes nothing: it redoes the latest undo this session continues",
            ))
        });
    }
    let rest = after("/undo")?;
    let words: Vec<&str> = rest.split_whitespace().collect();
    Some(match words.as_slice() {
        [] => Ok(Command::Undo(None)),
        ["before", turn] => Ok(Command::Before((*turn).to_owned())),
        [turn] if *turn != "before" => Ok(Command::Undo(Some((*turn).to_owned()))),
        _ => Err(RpcError::invalid_params(
            "write /undo, /undo <turn> or /undo before <turn>, a turn named by its identity or \
             its position (#12)",
        )),
    })
}

/// The words after `name`, `/tell` or `/programs`, in a prompt's, if they are
/// one: what the person tells an agent program at work or asks of one, never
/// sent as a prompt.
pub(crate) fn after<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let rest = text.trim().strip_prefix(name)?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(|| rest.trim())
}

/// The commands every session offers beside its MCP prompts: those the one
/// table of client commands marks the editor's, `/undo`, `/redo`, `/tell`,
/// `/programs`, `/next` and `/now`, each with the table's help and arguments, so the editor offers what its parser takes
/// and no other. The MCP prompts' own entry stands for each prompt an
/// integration offers, which the adapter lists from the host.
pub(crate) fn commands() -> Vec<AvailableCommand> {
    oath_protocol::CLIENT_COMMANDS
        .iter()
        .filter(|command| command.editor.yes() && !command.name.starts_with("/mcp."))
        .map(|command| AvailableCommand {
            name: command.bare().to_owned(),
            // A command it names is typed here with the sigil an editor's commands have.
            description: command.help.replace("`:", "/").replace('`', ""),
            input: (!command.arguments.is_empty()).then(|| CommandInput {
                hint: command.arguments.to_owned(),
            }),
        })
        .collect()
}

/// The option that makes the plan, and the one that leaves it.
const RESTORE: &str = "restore";
const CANCEL: &str = "cancel";

/// The answers a plan is put to the editor with: "Restore" and "Cancel".
pub(crate) fn options() -> Vec<PermissionOption> {
    vec![
        PermissionOption {
            option_id: RESTORE.to_owned(),
            name: "Restore".to_owned(),
            kind: PermissionOptionKind::AllowOnce,
        },
        PermissionOption {
            option_id: CANCEL.to_owned(),
            name: "Cancel".to_owned(),
            kind: PermissionOptionKind::RejectOnce,
        },
    ]
}

/// Whether the option chosen makes the plan: "Restore" alone, never an
/// option the editor was not offered.
pub(crate) fn makes(option_id: &str) -> bool {
    option_id == RESTORE
}

/// A wire vocabulary's member as the wire spells it.
fn word<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => word,
        _ => "?".to_owned(),
    }
}

/// What a restore undoes, as the request's title says it.
pub(crate) fn title(target: &UndoTarget) -> String {
    match target {
        UndoTarget::Turn(turn) => format!("Undo turn {turn} and every later turn?"),
        UndoTarget::Before(turn) => format!("Go back to before turn {turn}?"),
        UndoTarget::Restore(restore) => format!("Redo restore {restore}?"),
    }
}

/// The plan as the permission request shows it: what it undoes and where the
/// conversation goes back to, every path listed with what it does and why, the
/// counts, what it cannot undo, what the archive ends and what still runs, the
/// other sessions, the filesystem, what the person is told plainly, and then
/// the difference of the text files it would write, each as a change. Revealed
/// and fenced.
pub(crate) fn plan_content(plan: &RestorePlan, cwd: &Path) -> Vec<ToolCallContent> {
    let mut lines = Vec::new();
    if let Some(turn) = plan.returns_before {
        lines.push(format!(
            "The folder and the conversation go back to before turn {turn}."
        ));
    }
    if let (Some(checkpoint), Some(session)) = (plan.checkpoint_id, plan.forks_from) {
        lines.push(format!(
            "The conversation continues in a new session, forked from checkpoint {checkpoint} of \
             session {session}; this one is archived."
        ));
    }
    lines.push(if plan.entries.is_empty() && plan.unlisted == 0 {
        "Paths: none.".to_owned()
    } else {
        "Paths:".to_owned()
    });
    for entry in &plan.entries {
        let mut line = format!("  {:<15} {}", word(&entry.disposition), reveal(&entry.path));
        if let Some(writer) = &entry.writer {
            line.push_str(&format!("; changed by {}", word(writer)));
        }
        if let Some(why) = entry.not_kept {
            line.push_str(&format!("; not kept: {}", word(&why)));
        }
        if entry.instruction {
            line.push_str("; a project instruction file");
        }
        if let Some(note) = &entry.note {
            line.push_str(&format!("; {}", reveal(note)));
        }
        lines.push(line);
    }
    if plan.unlisted > 0 {
        lines.push(format!(
            "  and {} more path(s), past what one answer lists; the plan covers them all",
            plan.unlisted
        ));
    }
    if !plan.counts.is_empty() {
        lines.push(format!(
            "Counts: {}.",
            plan.counts
                .iter()
                .map(|(disposition, count)| format!("{count} {}", word(disposition)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let left = plan
        .counts
        .iter()
        .filter(|(disposition, _)| {
            !matches!(
                disposition,
                RestoreDisposition::Restore | RestoreDisposition::Already
            )
        })
        .map(|(_, count)| count)
        .sum::<u64>();
    if left > 0 {
        lines.push(format!(
            "It leaves {left} path(s) as they are, each named above with why; `oath session \
             undo` names one to put back all the same."
        ));
    }
    if !plan.instruction_files.is_empty() {
        lines.push(format!(
            "Instruction files it writes, each followed only at the content last accepted: {}.",
            plan.instruction_files
                .iter()
                .map(|path| reveal(path).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if plan.cannot_undo.is_empty() {
        lines.push("Nothing the undone turns did reached beyond the folder.".to_owned());
    } else {
        lines.push("It cannot undo what reached beyond the folder:".to_owned());
        for operation in &plan.cannot_undo {
            lines.push(format!(
                "  operation {} ({}, under {})",
                operation.operation_id,
                reveal(&operation.tool),
                reveal(&operation.capability)
            ));
        }
        if plan.cannot_undo_unnamed > 0 {
            lines.push(format!("  and {} more", plan.cannot_undo_unnamed));
        }
    }
    if !plan.ending.is_empty() {
        lines.push("The archive ends:".to_owned());
        for ending in &plan.ending {
            lines.push(match ending {
                ArchiveEnding::Process { process_id, .. } => format!("  process {process_id}"),
                ArchiveEnding::Kernel { kernel_id } => {
                    format!("  the Python kernel {kernel_id}, its namespace saved first")
                }
                ArchiveEnding::Server { integration_id } => {
                    format!("  the local server of {integration_id}")
                }
                ArchiveEnding::RemoteTask { remote_task_id, .. } => {
                    format!("  remote task {remote_task_id}, asked to cancel")
                }
                ArchiveEnding::ProgramTask {
                    program_task_id, ..
                } => {
                    format!("  agent program's task {program_task_id}")
                }
            });
        }
    }
    if !plan.processes.is_empty() {
        lines.push(
            "Still running with the folder writable, which the archive does not end:".to_owned(),
        );
        for process in &plan.processes {
            lines.push(format!(
                "  process {} of session {}",
                process.process_id, process.session_id
            ));
        }
    }
    if !plan.overlapped.is_empty() {
        lines.push(format!(
            "Other sessions whose turns ran in the folder during an undone turn: {}.",
            plan.overlapped
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(filesystem) = &plan.filesystem {
        lines.push(format!(
            "The folder's filesystem: {}{}.",
            reveal(filesystem),
            if plan.may_be_refused {
                ", where a restore may be refused"
            } else {
                ""
            }
        ));
    }
    for note in &plan.notes {
        lines.push(format!("Note: {}", reveal(note)));
    }
    let mut content = vec![
        ToolCallContent::text(crate::translate::fenced(&lines.join("\n"))),
        ToolCallContent::text(
            "Nothing is restored unless you choose Restore, which makes this plan and no other.",
        ),
    ];
    content.extend(differences(plan, cwd));
    content
}

/// The difference of the text files the plan writes, each as a change the
/// editor shows, its lines revealed; and how much of it was not shown.
fn differences(plan: &RestorePlan, cwd: &Path) -> Vec<ToolCallContent> {
    let mut content = plan
        .diff
        .as_deref()
        .map(|diff| crate::translate::diffs(&reveal_keeping_lines(diff), cwd, false))
        .unwrap_or_default();
    if plan.diff_omitted > 0 {
        content.push(ToolCallContent::text(format!(
            "{} more byte(s) of the difference are not shown.",
            plan.diff_omitted
        )));
    }
    content
}

/// The restore as its tool call shows it once made: for one completed, each
/// restored text file's difference, and that the conversation went back, what
/// the editor still shows after that point no longer the agent's, and which
/// session it continues in; for one that did not, why, revealed.
pub(crate) fn restored(
    plan: &RestorePlan,
    outcome: &RestoreOutcome,
    left: oath_core::ids::SessionId,
    cwd: &Path,
) -> (ToolCallStatus, Vec<ToolCallContent>) {
    let restored = outcome
        .counts
        .get(&RestoreDisposition::Restore)
        .copied()
        .unwrap_or(0);
    match outcome.status {
        RestoreState::Completed => {
            let redo = matches!(plan.target, UndoTarget::Restore(_));
            let back = match (redo, plan.returns_before) {
                (true, _) => "The redo put back what the undo had undone, and the conversation \
                              with it"
                    .to_owned(),
                (false, Some(turn)) => format!(
                    "The conversation went back to before turn {turn}: what this editor still \
                     shows after it is no longer the agent's, and your own message for it must \
                     be typed again if you still want it"
                ),
                (false, None) => "The conversation went back with the folder: what this editor \
                                  still shows after that point is no longer the agent's"
                    .to_owned(),
            };
            let continues = outcome.continued_in.map_or_else(String::new, |continues| {
                format!("; it continues in session {continues}, and session {left} is archived")
            });
            let mut content = vec![ToolCallContent::text(format!(
                "Restored {restored} path(s). {back}{continues}."
            ))];
            content.extend(differences(plan, cwd));
            (ToolCallStatus::Completed, content)
        }
        RestoreState::RolledBack => {
            let mut text = "Rolled back: every path it wrote is as it was, and the conversation \
                            too."
                .to_owned();
            if let Some(path) = &outcome.path {
                text.push_str(&format!(" The path found changed: {}.", reveal(path)));
            }
            if let Some(reason) = &outcome.reason {
                text.push_str(&format!(" Why: {}.", reveal(reason)));
            }
            (ToolCallStatus::Failed, vec![ToolCallContent::text(text)])
        }
        RestoreState::Open | RestoreState::RollingBack => {
            let mut text = "It is not settled: the folder waits for it, and `oath doctor` says \
                            what it waits for."
                .to_owned();
            if let Some(reason) = &outcome.reason {
                text.push_str(&format!(" Why: {}.", reveal(reason)));
            }
            (ToolCallStatus::Failed, vec![ToolCallContent::text(text)])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_protocol::dto::{RestoreEntry, RestoreEntryKind, RestorePlanEntry};

    const HIDDEN: &str = "\u{202E}";

    // `/undo`, `/undo <turn>`, `/undo before
    // <turn>` and `/redo` typed as a prompt are the command, words that
    // start as one and do not read as one are refused, never sent, and
    // anything else is the person's words.
    #[test]
    fn undo_typed_as_a_prompt_is_the_command_and_never_the_persons_words() {
        assert_eq!(command("/undo").unwrap().unwrap(), Command::Undo(None));
        assert_eq!(
            command("  /undo #2 ").unwrap().unwrap(),
            Command::Undo(Some("#2".into()))
        );
        assert_eq!(
            command("/undo before 3").unwrap().unwrap(),
            Command::Before("3".into())
        );
        assert_eq!(command("/redo").unwrap().unwrap(), Command::Redo);
        for refused in ["/undo before", "/undo 1 2", "/redo it", "/undo before 1 2"] {
            assert!(
                matches!(command(refused), Some(Err(_))),
                "{refused} is refused, not sent"
            );
        }
        for words in [
            "/undoing",
            "undo that",
            "please /undo",
            "/mcp.x.y",
            "/redone",
        ] {
            assert!(command(words).is_none(), "{words} is the person's");
        }
        let mut offered: Vec<String> = commands().into_iter().map(|c| c.name).collect();
        offered.sort();
        assert_eq!(
            offered,
            [
                "archive",
                "browser",
                "context",
                "fork",
                "next",
                "now",
                "pause",
                "processes",
                "programs",
                "proposals",
                "redo",
                "resume",
                "servers",
                "status",
                "tell",
                "title",
                "undo",
                "usage",
                "waiting"
            ]
        );
        assert!(makes("restore"));
        assert!(!makes("cancel") && !makes("allow-once") && !makes(""));
    }

    // The editor's available commands are the one table's that it offers, each
    // by the table's name, help and arguments; each of them, typed as the
    // editor sends it, is read by the editor's parser as a command, and the MCP
    // prompts' by the prompt parser; no command the table says the editor does
    // not offer is read as one.
    #[test]
    fn the_editors_commands_are_the_one_tables_and_its_parser_reads_each() {
        let offered: Vec<AvailableCommand> = commands();
        let table: Vec<&oath_protocol::ClientCommand> = oath_protocol::CLIENT_COMMANDS
            .iter()
            .filter(|command| command.editor.yes())
            .collect();
        for command in &table {
            let typed = format!("/{}", &command.example[1..]);
            if command.name.starts_with("/mcp.") {
                assert!(
                    oath_protocol::prompt_command::parse(command.example).is_some(),
                    "{typed}"
                );
                continue;
            }
            let shown = offered
                .iter()
                .find(|available| available.name == command.bare())
                .unwrap_or_else(|| panic!("{} is not offered", command.name));
            let as_typed = command.help.replace("`:", "/").replace('`', "");
            assert_eq!(shown.description, as_typed);
            assert!(!shown.description.contains(" :"), "{}", shown.description);
            assert_eq!(
                shown.input.as_ref().map(|input| input.hint.as_str()),
                (!command.arguments.is_empty()).then_some(command.arguments)
            );
            assert!(
                matches!(command_of(&typed), Some(Ok(_)))
                    || of_programs(&typed)
                    || after(&typed, "/browser").is_some()
                    || after(&typed, crate::kept::NAME).is_some()
                    || after(&typed, "/proposals").is_some()
                    || after(&typed, "/waiting").is_some()
                    || after(&typed, "/servers").is_some()
                    || matches!(crate::commands::of_session(&typed), Some(Ok(_)))
                    || crate::adapter::saying(&typed).is_ok_and(|(words, _)| words != typed),
                "{typed} is not read as a command"
            );
        }
        assert_eq!(
            offered.len(),
            table.len() - 1,
            "the editor offers a command the table does not give it"
        );
        for command in oath_protocol::CLIENT_COMMANDS
            .iter()
            .filter(|command| !command.editor.yes() && command.name.starts_with(':'))
            .filter(|command| !command.name.contains(' '))
        {
            let typed = format!("/{}", command.bare());
            assert!(
                command_of(&typed).is_none()
                    && !of_programs(&typed)
                    && crate::commands::of_session(&typed).is_none(),
                "{typed} is read as a command"
            );
        }
    }

    fn of_programs(text: &str) -> bool {
        after(text, "/tell").or(after(text, "/programs")).is_some()
    }

    fn command_of(text: &str) -> Option<Result<Command, RpcError>> {
        command(text)
    }

    fn plan() -> RestorePlan {
        RestorePlan {
            digest: "blake3:00".to_owned(),
            target: UndoTarget::Turn(oath_core::ids::TurnId::generate()),
            checkpoint_id: None,
            forks_from: None,
            returns_before: Some(oath_core::ids::TurnId::generate()),
            entries: vec![RestorePlanEntry {
                path: format!("src/evil{HIDDEN}txt.rs"),
                disposition: RestoreDisposition::ChangedSince,
                writer: None,
                now: Some(RestoreEntry {
                    kind: RestoreEntryKind::File,
                    mode: Some(0o644),
                    size: Some(3),
                    digest: None,
                    link_target: None,
                }),
                becomes: None,
                not_kept: None,
                instruction: false,
                note: Some(format!("changed {HIDDEN}between\nspans")),
            }],
            unlisted: 0,
            counts: [(RestoreDisposition::ChangedSince, 1)].into(),
            instruction_files: vec![format!("AGENTS{HIDDEN}.md")],
            cannot_undo: vec![oath_protocol::dto::UndoneOperation {
                operation_id: oath_core::ids::OperationId::generate(),
                tool: format!("skill{HIDDEN}"),
                capability: "network.connect".to_owned(),
            }],
            cannot_undo_unnamed: 0,
            ending: Vec::new(),
            processes: Vec::new(),
            overlapped: Vec::new(),
            filesystem: Some(format!("ext4{HIDDEN}")),
            may_be_refused: false,
            diff: Some(format!(
                "--- a/notes{HIDDEN}.txt\n+++ b/notes{HIDDEN}.txt\n@@ -1 +1 @@\n-good{HIDDEN}bye\n+hello\n"
            )),
            diff_omitted: 0,
            notes: vec![format!("named {HIDDEN}x")],
        }
    }

    fn texts(content: &[ToolCallContent]) -> String {
        serde_json::to_string(content).unwrap()
    }

    // Everything of a plan the editor is sent, its paths, note, tool,
    // filesystem and every line of its difference, is revealed, and the plan
    // names what it leaves and what it cannot undo.
    #[test]
    fn everything_a_plan_sends_the_editor_is_revealed() {
        let content = plan_content(&plan(), Path::new("/w"));
        let sent = texts(&content);
        assert!(!sent.contains(HIDDEN), "{sent}");
        for wanted in [
            "src/evil\\\\u{202E}txt.rs",
            "changed \\\\u{202E}between\\\\nspans",
            "AGENTS\\\\u{202E}.md",
            "skill\\\\u{202E}",
            "ext4\\\\u{202E}",
            "named \\\\u{202E}x",
            "It leaves 1 path(s) as they are",
            "It cannot undo what reached beyond the folder",
            "choose Restore",
        ] {
            assert!(sent.contains(wanted), "{wanted}: {sent}");
        }
        let diff = content
            .iter()
            .find_map(|c| match c {
                ToolCallContent::Diff {
                    path,
                    old_text,
                    new_text,
                } => Some((path.clone(), old_text.clone(), new_text.clone())),
                ToolCallContent::Content { .. } | ToolCallContent::Session { .. } => None,
            })
            .expect("the difference is shown as a change");
        assert_eq!(diff.0, "/w/notes\\u{202E}.txt");
        assert_eq!(diff.1.as_deref(), Some("good\\u{202E}bye\n"));
        assert_eq!(diff.2, "hello\n");
    }

    // A restore made is shown with each restored file's difference, saying the
    // conversation went back and where it continues; one rolled back says why,
    // revealed.
    #[test]
    fn a_restore_says_where_the_conversation_continues_or_why_it_did_not_complete() {
        let (left, fork) = (
            oath_core::ids::SessionId::generate(),
            oath_core::ids::SessionId::generate(),
        );
        let completed = RestoreOutcome {
            restore_id: oath_core::ids::RestoreId::generate(),
            status: RestoreState::Completed,
            counts: [(RestoreDisposition::Restore, 1)].into(),
            continued_in: Some(fork),
            path: None,
            reason: None,
        };
        let (status, content) = restored(&plan(), &completed, left, Path::new("/w"));
        assert_eq!(status, ToolCallStatus::Completed);
        let sent = texts(&content);
        assert!(sent.contains("Restored 1 path(s)"), "{sent}");
        assert!(sent.contains("no longer the agent's"), "{sent}");
        assert!(
            sent.contains(&format!(
                "continues in session {fork}, and session {left} is archived"
            )),
            "{sent}"
        );
        assert!(
            content
                .iter()
                .any(|c| matches!(c, ToolCallContent::Diff { .. }))
        );
        let rolled = RestoreOutcome {
            status: RestoreState::RolledBack,
            continued_in: None,
            path: Some(format!("a{HIDDEN}b")),
            reason: Some(format!("changed\r{HIDDEN}")),
            ..completed
        };
        let (status, content) = restored(&plan(), &rolled, left, Path::new("/w"));
        assert_eq!(status, ToolCallStatus::Failed);
        let sent = texts(&content);
        assert!(!sent.contains(HIDDEN), "{sent}");
        assert!(sent.contains("a\\\\u{202E}b"), "{sent}");
        let waiting = RestoreOutcome {
            status: RestoreState::Open,
            path: None,
            reason: Some(format!("waits for {HIDDEN}x")),
            ..rolled
        };
        let (status, content) = restored(&plan(), &waiting, left, Path::new("/w"));
        assert_eq!(status, ToolCallStatus::Failed);
        let sent = texts(&content);
        assert!(!sent.contains(HIDDEN), "{sent}");
        assert!(sent.contains("not settled"), "{sent}");
    }
}

//! Undo as a person reads it: a session's history as `session.restore_points`
//! lists it, a restore's plan before it is made, and what the restore came to.
//! `oath session restore-points`, `undo` and `redo` print these lines, and the
//! shell's `:undo` may.
//!
//! **Every path and every line of text revealed.** A path, a person's first
//! line, a note, a reason and a configuration line are printed as
//! [`reveal`] writes them, every character no person can see written as its
//! escape, so a file named to look like another, or to rewrite the line before
//! it, reads as what it is; a difference's lines are behind the [`GUTTER`],
//! line feeds kept.

use oath_core::text::{reveal, reveal_keeping_lines};
use oath_protocol::dto::{
    ArchiveEnding, NotKeptReason, RestoreCoverage, RestoreEntry, RestoreEntryKind, RestoreOutcome,
    RestorePlan, RestorePointListing, RestoreState, UndoTarget,
};

use super::GUTTER;

/// A wire vocabulary's member as the wire spells it: `CHANGED_SINCE`.
fn word<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => word,
        _ => "?".to_owned(),
    }
}

/// What a restore undoes, as a person reads it.
#[must_use]
pub fn target_text(target: &UndoTarget) -> String {
    match target {
        UndoTarget::Turn(turn) => format!("an undo of turn {turn} and every later turn"),
        UndoTarget::Before(turn) => format!("a restore to before turn {turn}"),
        UndoTarget::Restore(restore) => format!("a redo of restore {restore}"),
    }
}

/// An entry as a plan shows it: its kind, its bits and size, a link's
/// target revealed; `absent` for none.
fn entry_text(entry: Option<&RestoreEntry>) -> String {
    let Some(entry) = entry else {
        return "absent".to_owned();
    };
    let mode = entry
        .mode
        .map(|mode| format!(", mode {mode:o}"))
        .unwrap_or_default();
    match entry.kind {
        RestoreEntryKind::Directory => format!("a directory{mode}"),
        RestoreEntryKind::File => format!(
            "a file{mode}{}",
            entry
                .size
                .map(|size| format!(", {size} bytes"))
                .unwrap_or_default()
        ),
        RestoreEntryKind::Link => format!(
            "a link to {}",
            reveal(entry.link_target.as_deref().unwrap_or(""))
        ),
        RestoreEntryKind::Other => "a FIFO, socket or device".to_owned(),
        RestoreEntryKind::Secret => "a secret path".to_owned(),
    }
}

/// Why a path's content was not kept, in a person's words.
fn not_kept_text(why: NotKeptReason) -> &'static str {
    match why {
        NotKeptReason::TooLarge => "larger than a restore point keeps",
        NotKeptReason::Secret => "a secret path, never kept",
        NotKeptReason::Ignored => "ignored by Git, past what a restore point keeps of it",
        NotKeptReason::Excluded => "left by [undo] exclude",
        NotKeptReason::OtherKind => "not a directory, a file or a link",
        NotKeptReason::Unreadable => "its owner cannot read it",
        NotKeptReason::Changing => "it would not hold still while it was read",
        NotKeptReason::PastBound => "past the walk's bounds",
        NotKeptReason::FolderBound => "past the folder's bound of kept content",
        NotKeptReason::DiskFloor => "the disk was too full",
        NotKeptReason::IgnoreUnanswered => "Git could not say whether it is ignored",
    }
}

/// A restore's plan as `oath session undo` and `redo` print it before they
/// ask: what it undoes and where the conversation goes back to, every path
/// listed with what it does and why, the counts, the instruction files it
/// writes, what it cannot undo, what the archive ends and what still runs, the
/// other sessions that worked there, the filesystem, the difference when asked,
/// and what the person is told plainly.
#[must_use]
pub fn plan_lines(plan: &RestorePlan) -> Vec<String> {
    let mut out = vec![format!("the plan of {}", target_text(&plan.target))];
    if let Some(turn) = plan.returns_before {
        out.push(format!(
            "the folder and the conversation go back to before turn {turn}"
        ));
    }
    if let (Some(checkpoint), Some(session)) = (plan.checkpoint_id, plan.forks_from) {
        out.push(format!(
            "the conversation continues in a new session, forked from checkpoint {checkpoint} \
             of session {session}"
        ));
    }
    if plan.entries.is_empty() && plan.unlisted == 0 {
        out.push("paths: none".to_owned());
    } else {
        out.push("paths:".to_owned());
    }
    for entry in &plan.entries {
        let mut line = format!("  {:<15} {}", word(&entry.disposition), reveal(&entry.path));
        line.push_str(&format!(
            ": {} now, {}",
            entry_text(entry.now.as_ref()),
            match &entry.becomes {
                Some(becomes) => format!("would be {}", entry_text(Some(becomes))),
                None => "would be removed".to_owned(),
            }
        ));
        if let Some(writer) = &entry.writer {
            line.push_str(&format!("; changed by {}", word(writer)));
        }
        if let Some(why) = entry.not_kept {
            line.push_str(&format!("; not kept: {}", not_kept_text(why)));
        }
        if entry.instruction {
            line.push_str("; a project instruction file");
        }
        if let Some(note) = &entry.note {
            line.push_str(&format!("; {}", reveal(note)));
        }
        out.push(line);
    }
    if plan.unlisted > 0 {
        out.push(format!(
            "  and {} more path(s), past what one answer lists; the digest covers them all",
            plan.unlisted
        ));
    }
    if !plan.counts.is_empty() {
        out.push(format!(
            "counts: {}",
            plan.counts
                .iter()
                .map(|(disposition, count)| format!("{count} {}", word(disposition)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !plan.instruction_files.is_empty() {
        out.push(format!(
            "instruction files it writes, each followed only at the content last accepted: {}",
            plan.instruction_files
                .iter()
                .map(|path| reveal(path).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if plan.cannot_undo.is_empty() {
        out.push("what reached beyond the folder: nothing".to_owned());
    } else {
        out.push("it cannot undo what reached beyond the folder:".to_owned());
        for operation in &plan.cannot_undo {
            out.push(format!(
                "  operation {} ({}, under {})",
                operation.operation_id,
                reveal(&operation.tool),
                reveal(&operation.capability)
            ));
        }
        if plan.cannot_undo_unnamed > 0 {
            out.push(format!("  and {} more", plan.cannot_undo_unnamed));
        }
    }
    if !plan.ending.is_empty() {
        out.push("the archive ends:".to_owned());
        for ending in &plan.ending {
            out.push(match ending {
                ArchiveEnding::Process {
                    process_id,
                    operation_id,
                } => format!(
                    "  process {process_id}{}",
                    operation_id
                        .map(|operation| format!(", started by operation {operation}"))
                        .unwrap_or_default()
                ),
                ArchiveEnding::Kernel { kernel_id } => {
                    format!("  the Python kernel {kernel_id}, its namespace saved first")
                }
                ArchiveEnding::Server { integration_id } => {
                    format!("  the local server of {integration_id}")
                }
                ArchiveEnding::RemoteTask {
                    remote_task_id,
                    operation_id,
                } => format!(
                    "  remote task {remote_task_id}, asked to cancel{}",
                    operation_id
                        .map(|operation| format!(", delegated by operation {operation}"))
                        .unwrap_or_default()
                ),
                ArchiveEnding::ProgramTask {
                    program_task_id,
                    operation_id,
                } => format!(
                    "  agent program's task {program_task_id}{}",
                    operation_id
                        .map(|operation| format!(", delegated by operation {operation}"))
                        .unwrap_or_default()
                ),
            });
        }
    }
    if !plan.processes.is_empty() {
        out.push(
            "still running with the folder writable, which the archive does not end:".to_owned(),
        );
        for process in &plan.processes {
            out.push(format!(
                "  process {} of session {}",
                process.process_id, process.session_id
            ));
        }
    }
    if !plan.overlapped.is_empty() {
        out.push(format!(
            "other sessions whose turns ran in the folder during an undone turn: {}",
            plan.overlapped
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(filesystem) = &plan.filesystem {
        out.push(format!(
            "the folder's filesystem: {}{}",
            reveal(filesystem),
            if plan.may_be_refused {
                ", where a restore may be refused"
            } else {
                ""
            }
        ));
    }
    if let Some(diff) = &plan.diff {
        out.push("its difference (- removed, + added):".to_owned());
        out.extend(
            reveal_keeping_lines(diff)
                .lines()
                .map(|line| format!("{GUTTER}{line}")),
        );
        if plan.diff_omitted > 0 {
            out.push(format!(
                "  ... {} more byte(s) of it not shown",
                plan.diff_omitted
            ));
        }
    }
    for note in &plan.notes {
        out.push(format!("note: {}", reveal(note)));
    }
    out
}

/// What a restore came to, as `oath session undo` and `redo` print it: its
/// state and, once it completed, the session the conversation continues in and
/// the one archived; otherwise why.
#[must_use]
pub fn outcome_lines(
    outcome: &RestoreOutcome,
    session: oath_core::ids::SessionId,
    redo: bool,
) -> Vec<String> {
    let restored = outcome
        .counts
        .get(&oath_protocol::dto::RestoreDisposition::Restore)
        .copied()
        .unwrap_or(0);
    let mut out = vec![format!(
        "restore {} {}: {restored} path(s) put back",
        outcome.restore_id,
        word(&outcome.status)
    )];
    match (outcome.status, outcome.continued_in) {
        (RestoreState::Completed, Some(continues)) => out.push(if redo {
            format!(
                "the conversation continues in session {continues}, brought back; {session} is \
                 archived"
            )
        } else {
            format!("the conversation continues in session {continues}; {session} is archived")
        }),
        (RestoreState::RolledBack, _) => {
            out.push(
                "it was rolled back: every path it wrote is as it was, and the conversation too"
                    .to_owned(),
            );
            if let Some(path) = &outcome.path {
                out.push(format!("the path found changed: {}", reveal(path)));
            }
            if let Some(reason) = &outcome.reason {
                out.push(format!("why: {}", reveal(reason)));
            }
        }
        _ => {
            out.push(
                "it is not settled: the folder waits for it, and `oath doctor` says what it \
                 waits for"
                    .to_owned(),
            );
            if let Some(reason) = &outcome.reason {
                out.push(format!("why: {}", reveal(reason)));
            }
        }
    }
    out
}

/// A session's history as `oath session restore-points` prints it: whether undo
/// is on, where the conversation continues, each turn newest first with its
/// position, its identity, the session holding it, when it began, the person's
/// first line and what it changed, how far back undo reaches, the restores, and
/// the directories left out with the line that would change each.
#[must_use]
pub fn listing_lines(listing: &RestorePointListing) -> Vec<String> {
    let mut out = vec![if listing.enabled {
        "undo is on: a restore point is taken before each span of a turn's work".to_owned()
    } else {
        "undo is off for this host ([undo] enabled = false): no restore point is taken".to_owned()
    }];
    if let Some(continues) = listing.continued_in {
        out.push(format!(
            "a restore archived this session: its conversation continues in session {continues}"
        ));
    }
    if let Some(deleted) = listing.continuation_deleted {
        out.push(format!(
            "a restore archived this session, and session {deleted}, on the way to where its \
             conversation continues, was deleted"
        ));
    }
    if listing.turns.is_empty() && listing.unlisted_turns == 0 {
        out.push("turns: none".to_owned());
    } else {
        out.push("turns, newest first:".to_owned());
    }
    for turn in &listing.turns {
        out.push(format!(
            "  #{} {} of session {} began {}: {}",
            turn.position,
            turn.turn_id,
            turn.session_id,
            turn.began_at.to_rfc3339(),
            if turn.first_line.is_empty() {
                "(no message started it)".to_owned()
            } else {
                format!("\"{}\"", reveal(&turn.first_line))
            }
        ));
        let mut said = Vec::new();
        if turn.changed.is_empty() {
            said.push("changed nothing kept".to_owned());
        } else {
            said.push(format!(
                "changed {}",
                turn.changed
                    .iter()
                    .map(|(kind, count)| format!("{count} {}", word(kind)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        said.push(match turn.coverage {
            RestoreCoverage::Whole => "kept whole".to_owned(),
            RestoreCoverage::Partial => "kept in part".to_owned(),
            RestoreCoverage::None => "its folder cannot be put back".to_owned(),
        });
        if turn.reached_beyond > 0 {
            said.push(format!(
                "{} operation(s) reached beyond the folder, which no undo undoes",
                turn.reached_beyond
            ));
        }
        if let Some(restore) = turn.undone_by {
            said.push(format!("undone by restore {restore}"));
        }
        if turn.expired {
            said.push("expired: undo no longer reaches it".to_owned());
        }
        out.push(format!("      {}", said.join("; ")));
    }
    if listing.unlisted_turns > 0 {
        out.push(format!(
            "  and {} older turn(s), past what one answer lists",
            listing.unlisted_turns
        ));
    }
    out.push(match listing.reaches_back_to {
        Some(position) => format!("undo reaches back to #{position}"),
        None => "undo reaches no turn of this history".to_owned(),
    });
    if !listing.restores.is_empty() {
        out.push("restores, newest first:".to_owned());
    }
    for restore in &listing.restores {
        out.push(format!(
            "  restore {}: {}, {}{}",
            restore.restore_id,
            target_text(&restore.target),
            word(&restore.status),
            restore
                .continued_in
                .map(|continues| format!(", continued in session {continues}"))
                .unwrap_or_default()
        ));
    }
    if listing.unlisted_restores > 0 {
        out.push(format!(
            "  and {} older restore(s), past what one answer lists",
            listing.unlisted_restores
        ));
    }
    if !listing.left_out.is_empty() {
        out.push("left out of the folder's restore points:".to_owned());
    }
    for directory in &listing.left_out {
        out.push(format!(
            "  {} ({}, {} entries and {} bytes as far as measured): {}",
            reveal(&directory.path),
            match directory.why {
                NotKeptReason::Ignored => "a large ignored directory",
                NotKeptReason::FolderBound => "past the folder's bound of kept content",
                _ => "past the walk's entries",
            },
            directory.entries,
            directory.bytes,
            reveal(&directory.line)
        ));
    }
    out
}

/// What a person's publish says once the host answers that it waited for
/// its folder: the command line's words, and the shell's.
pub const PUBLISH_WAITED: &str = "the publish waited for the folder: a scan for a turn's restore \
                                  point, a restore or another publish held it";

/// What the shell's `:publish` says of a person's publish: that it waited for
/// its folder, when it did, and then whether it was written or which paths
/// conflicted, each revealed.
#[must_use]
pub fn published_lines(
    result: &oath_protocol::command::ChangesetPublishResult,
    changeset: oath_core::ids::ChangeSetId,
) -> Vec<String> {
    let mut out = Vec::new();
    if result.waited {
        out.push(format!("({PUBLISH_WAITED})"));
    }
    if result.conflicts.is_empty() {
        out.push(format!("(change set {changeset} {})", word(&result.status)));
    } else {
        out.push(format!(
            "(change set {changeset} {}: the folder moved under it at {})",
            word(&result.status),
            result
                .conflicts
                .iter()
                .map(|path| reveal(path).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

/// What the shell says as a turn's span begins: when its restore point holds
/// the folder in part, or not at all, so the turn can be put back only so far.
/// A point that holds the whole says nothing, and a large ignored directory it
/// left out is named from the listing, with its line ([`left_out_line`]).
#[must_use]
pub fn span_taken_lines(frame: &oath_protocol::envelope::EventFrame) -> Vec<String> {
    let coverage = frame
        .data
        .get("coverage")
        .and_then(|value| serde_json::from_value::<RestoreCoverage>(value.clone()).ok());
    match coverage {
        Some(RestoreCoverage::Partial) => {
            let by: Vec<String> = frame
                .data
                .get("not_kept_by")
                .and_then(serde_json::Value::as_object)
                .map(|counts| {
                    counts
                        .iter()
                        .map(|(why, count)| format!("{count} {}", reveal(why)))
                        .collect()
                })
                .unwrap_or_default();
            vec![format!(
                "  (this turn's restore point holds the folder in part{}: what it did not reach \
                 or judge cannot be put back; `:undo list` names what its points leave out)",
                if by.is_empty() {
                    String::new()
                } else {
                    format!(", {} path(s) not kept", by.join(", "))
                }
            )]
        }
        Some(RestoreCoverage::None) => vec![
            "  (no restore point holds this turn's folder: what it changes there cannot be put \
             back)"
                .to_owned(),
        ],
        _ => Vec::new(),
    }
}

/// What the shell says as a turn's span ends having changed paths: how many,
/// and `:undo`. `None` for a span that changed nothing.
#[must_use]
pub fn span_closed_line(frame: &oath_protocol::envelope::EventFrame) -> Option<String> {
    let changed = frame
        .data
        .get("changed")
        .and_then(serde_json::Value::as_u64)
        .filter(|changed| *changed > 0)?;
    Some(if changed == 1 {
        "  this turn changed 1 path in the folder: `:undo` shows how to put it back".to_owned()
    } else {
        format!(
            "  this turn changed {changed} paths in the folder: `:undo` shows how to put them back"
        )
    })
}

/// A directory a folder's restore points leave out, as the shell names it
/// once in a session: why, its size as far as it was measured, and the `[undo]`
/// line that would change it, revealed.
#[must_use]
pub fn left_out_line(directory: &oath_protocol::dto::LeftOutDirectory) -> String {
    format!(
        "  ({} is left out of this folder's restore points, {}, {} entries and {} bytes as far as \
         measured; to change that, add to [undo] in your config.toml: {})",
        reveal(&directory.path),
        match directory.why {
            NotKeptReason::Ignored => "a large directory Git ignores",
            NotKeptReason::FolderBound => "past the folder's bound of kept content",
            _ => "past the walk's entries",
        },
        directory.entries,
        directory.bytes,
        reveal(&directory.line)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_protocol::dto::{
        LeftOutDirectory, RestorableTurn, RestoreDisposition, RestorePlanEntry, RestoreSummary,
    };

    const HIDDEN: &str = "\u{202E}";

    fn plan() -> RestorePlan {
        RestorePlan {
            digest: "blake3:00".to_owned(),
            target: UndoTarget::Turn(oath_core::ids::TurnId::generate()),
            checkpoint_id: None,
            forks_from: None,
            returns_before: None,
            entries: vec![RestorePlanEntry {
                path: format!("src/evil{HIDDEN}txt.rs"),
                disposition: RestoreDisposition::ChangedSince,
                writer: None,
                now: Some(RestoreEntry {
                    kind: RestoreEntryKind::Link,
                    mode: None,
                    size: None,
                    digest: None,
                    link_target: Some(format!("../out{HIDDEN}side\nfake")),
                }),
                becomes: None,
                not_kept: None,
                instruction: false,
                note: Some(format!("changed {HIDDEN}between\rtwo spans")),
            }],
            unlisted: 0,
            counts: [(RestoreDisposition::ChangedSince, 1)].into(),
            instruction_files: vec![format!("AGENTS{HIDDEN}.md")],
            cannot_undo: vec![oath_protocol::dto::UndoneOperation {
                operation_id: oath_core::ids::OperationId::generate(),
                tool: format!("skill.x{HIDDEN}.y"),
                capability: format!("network{HIDDEN}.connect"),
            }],
            cannot_undo_unnamed: 0,
            ending: Vec::new(),
            processes: Vec::new(),
            overlapped: Vec::new(),
            filesystem: Some(format!("ext4{HIDDEN}")),
            may_be_refused: false,
            diff: Some(format!("--- a\n+++ b\n-old{HIDDEN}\n+new\r\n")),
            diff_omitted: 0,
            notes: vec![format!(
                "named {HIDDEN}x.txt\nand this plan does not touch it"
            )],
        }
    }

    // Every path, link target, note and line of a plan's difference is printed
    // revealed, so no character a person cannot see reaches the terminal and no
    // name rewrites or splits the line it is on.
    #[test]
    fn every_path_and_line_of_a_plan_is_printed_revealed() {
        let lines = plan_lines(&plan());
        let text = lines.join("\n");
        assert!(!text.contains(HIDDEN), "{text}");
        assert!(!text.contains('\r'), "{text}");
        assert!(text.contains("src/evil\\u{202E}txt.rs"), "{text}");
        assert!(text.contains("../out\\u{202E}side\\nfake"), "{text}");
        assert!(
            text.contains("changed \\u{202E}between\\rtwo spans"),
            "{text}"
        );
        assert!(text.contains("AGENTS\\u{202E}.md"), "{text}");
        assert!(text.contains("named \\u{202E}x.txt\\nand"), "{text}");
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with(GUTTER) && line.contains("-old\\u{202E}")),
            "{text}"
        );
        // A path's own line feed never starts a line of its own.
        assert!(lines.iter().all(|line| !line.starts_with("fake")), "{text}");
    }

    // A listing's first lines, paths and configuration lines are revealed too,
    // and an outcome's path and reason.
    #[test]
    fn every_path_and_line_of_a_listing_and_an_outcome_is_printed_revealed() {
        let listing = RestorePointListing {
            enabled: true,
            turns: vec![RestorableTurn {
                turn_id: oath_core::ids::TurnId::generate(),
                session_id: oath_core::ids::SessionId::generate(),
                position: 1,
                began_at: oath_core::time::Timestamp::UNIX_EPOCH,
                first_line: format!("fix {HIDDEN}it"),
                coverage: RestoreCoverage::Whole,
                changed: [(RestoreEntryKind::File, 2)].into(),
                reached_beyond: 0,
                undone_by: None,
                expired: false,
            }],
            unlisted_turns: 3,
            restores: vec![RestoreSummary {
                restore_id: oath_core::ids::RestoreId::generate(),
                target: UndoTarget::Turn(oath_core::ids::TurnId::generate()),
                status: RestoreState::Completed,
                continued_in: None,
            }],
            unlisted_restores: 0,
            continued_in: None,
            continuation_deleted: None,
            left_out: vec![LeftOutDirectory {
                path: format!(".dev{HIDDEN}loop"),
                why: NotKeptReason::Ignored,
                entries: 2_001,
                bytes: 9,
                line: format!("include = [\".dev{HIDDEN}loop/\"]"),
            }],
            reaches_back_to: Some(1),
        };
        let text = listing_lines(&listing).join("\n");
        assert!(!text.contains(HIDDEN), "{text}");
        assert!(text.contains("\"fix \\u{202E}it\""), "{text}");
        assert!(
            text.contains("include = [\".dev\\u{202E}loop/\"]"),
            "{text}"
        );
        assert!(text.contains("3 older turn(s)"), "{text}");
        assert!(text.contains("undo reaches back to #1"), "{text}");

        let outcome = RestoreOutcome {
            restore_id: oath_core::ids::RestoreId::generate(),
            status: RestoreState::RolledBack,
            counts: std::collections::BTreeMap::new(),
            continued_in: None,
            path: Some(format!("a{HIDDEN}b")),
            reason: Some(format!("changed\r{HIDDEN}")),
        };
        let text = outcome_lines(&outcome, oath_core::ids::SessionId::generate(), false).join("\n");
        assert!(!text.contains(HIDDEN) && !text.contains('\r'), "{text}");
        assert!(text.contains("a\\u{202E}b"), "{text}");
        let waiting = RestoreOutcome {
            status: RestoreState::Open,
            path: None,
            reason: Some(format!("waits for {HIDDEN}x")),
            ..outcome
        };
        let text = outcome_lines(&waiting, oath_core::ids::SessionId::generate(), false).join("\n");
        assert!(!text.contains(HIDDEN), "{text}");
        assert!(text.contains("not settled"), "{text}");
    }

    // The shell's publish says it waited for its folder, in the command line's
    // words, and names each conflicting path revealed.
    #[test]
    fn a_publish_says_it_waited_and_names_its_conflicts_revealed() {
        let changeset = oath_core::ids::ChangeSetId::generate();
        let waited = oath_protocol::command::ChangesetPublishResult {
            status: oath_protocol::dto::ChangesetState::Conflicted,
            conflicts: vec![format!("src/a{HIDDEN}.rs")],
            waited: true,
        };
        let text = published_lines(&waited, changeset).join("\n");
        assert!(text.contains(PUBLISH_WAITED), "{text}");
        assert!(text.contains("src/a\\u{202E}.rs"), "{text}");
        assert!(!text.contains(HIDDEN), "{text}");
        let quick = oath_protocol::command::ChangesetPublishResult {
            status: oath_protocol::dto::ChangesetState::Published,
            conflicts: Vec::new(),
            waited: false,
        };
        let text = published_lines(&quick, changeset).join("\n");
        assert!(!text.contains("waited"), "{text}");
        assert!(text.contains("PUBLISHED"), "{text}");
    }

    // A directory left out is named with why and the line that would change it,
    // both revealed.
    #[test]
    fn a_directory_left_out_is_named_with_its_line_revealed() {
        let line = left_out_line(&LeftOutDirectory {
            path: format!(".dev{HIDDEN}loop"),
            why: NotKeptReason::Ignored,
            entries: 2_001,
            bytes: 9,
            line: format!("include = [\".dev{HIDDEN}loop/\"]"),
        });
        assert!(!line.contains(HIDDEN), "{line}");
        assert!(line.contains(".dev\\u{202E}loop is left out"), "{line}");
        assert!(line.contains("a large directory Git ignores"), "{line}");
        assert!(
            line.contains("include = [\".dev\\u{202E}loop/\"]"),
            "{line}"
        );
    }

    // After an undo the person is told which session the conversation continues
    // in and which is archived; after a redo, that the original is brought
    // back.
    #[test]
    fn an_outcome_names_the_session_the_conversation_continues_in() {
        let (session, fork) = (
            oath_core::ids::SessionId::generate(),
            oath_core::ids::SessionId::generate(),
        );
        let outcome = RestoreOutcome {
            restore_id: oath_core::ids::RestoreId::generate(),
            status: RestoreState::Completed,
            counts: [(RestoreDisposition::Restore, 2)].into(),
            continued_in: Some(fork),
            path: None,
            reason: None,
        };
        let text = outcome_lines(&outcome, session, false).join("\n");
        assert!(text.contains("2 path(s) put back"), "{text}");
        assert!(
            text.contains(&format!(
                "the conversation continues in session {fork}; {session} is archived"
            )),
            "{text}"
        );
        let text = outcome_lines(&outcome, session, true).join("\n");
        assert!(text.contains("brought back"), "{text}");
    }
}

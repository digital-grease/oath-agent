//! The command line's help in a person's words: a walk of every command, hidden
//! ones among them, and every argument's help, failing on a design document's
//! citation, which belongs in a code comment, never in what a person reads.

use clap::CommandFactory as _;

/// What a citation of the design looks like.
fn cites(text: &str) -> Option<&'static str> {
    const WORDS: &[&str] = &[
        "§",
        "INV-",
        "IMP-",
        "ADR-",
        "SEC-",
        "EVT-",
        "INF-",
    ];
    if let Some(word) = WORDS.iter().find(|word| text.contains(**word)) {
        return Some(word);
    }
    // ` ` as a word, never `memory`.
    if text.match_indices("memo").any(|(at, word)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    }) {
        return Some("memo");
    }
    let bytes = text.as_bytes();
    // A backticked two-digit document number.
    if bytes
        .windows(4)
        .any(|w| w[0] == b'`' && w[1].is_ascii_digit() && w[2].is_ascii_digit() && w[3] == b'`')
    {
        return Some("a document's number");
    }
    // `Milestone ` and a number.
    if text
        .match_indices("Milestone ")
        .any(|(at, word)| text[at + word.len()..].starts_with(|c: char| c.is_ascii_digit()))
    {
        return Some("Milestone and a number");
    }
    None
}

/// Every help text under `command`, each with where it is.
fn texts(command: &clap::Command, path: &str, out: &mut Vec<(String, String)>) {
    let mut push = |what: &str, text: Option<&clap::builder::StyledStr>| {
        if let Some(text) = text {
            out.push((format!("{path} {what}"), text.to_string()));
        }
    };
    push("about", command.get_about());
    push("long about", command.get_long_about());
    push("before help", command.get_before_help());
    push("after help", command.get_after_help());
    for argument in command.get_arguments() {
        let name = argument.get_id().as_str();
        push(&format!("--{name}"), argument.get_help());
        push(&format!("--{name} (long)"), argument.get_long_help());
        for value in argument.get_possible_values() {
            push(&format!("--{name} {}", value.get_name()), value.get_help());
        }
    }
    for sub in command.get_subcommands() {
        texts(sub, &format!("{path} {}", sub.get_name()), out);
    }
}

// No help text cites a design identifier; the walk reaches every command,
// hidden ones among them.
#[test]
fn no_help_text_cites_the_design() {
    let command = crate::Cli::command();
    let mut found = Vec::new();
    texts(&command, "oath", &mut found);
    assert!(
        found.len() > 300,
        "the walk reaches every command: {}",
        found.len()
    );
    let citing: Vec<String> = found
        .iter()
        .filter_map(|(at, text)| cites(text).map(|why| format!("{at}: {why}: {text}")))
        .collect();
    assert!(
        citing.is_empty(),
        "{} help texts cite the design:\n{}",
        citing.len(),
        citing.join("\n")
    );
}

/// The long help of `oath session <name>`.
fn session_help(name: &str) -> String {
    let command = crate::Cli::command();
    let session = command
        .find_subcommand("session")
        .expect("oath session")
        .find_subcommand(name)
        .unwrap_or_else(|| panic!("oath session {name}"));
    session
        .get_long_about()
        .or_else(|| session.get_about())
        .map(ToString::to_string)
        .unwrap_or_default()
}

// Each command that follows a turn says it exits by the headless table, and
// `session resume`'s says when a daemon continues an interrupted task by
// itself, the hour and the count, and that otherwise the task waits for it, as
// guide/headless.md does. The numbers are the host's own: one changed fails
// here until the help says the new one.
#[test]
fn a_turns_commands_help_names_its_exit_codes_and_resume_the_hold() {
    for name in ["prompt", "resume", "answer"] {
        let help = session_help(name);
        assert!(
            help.contains("guide/headless.md") || help.contains("same codes as a prompt"),
            "oath session {name} names no exit codes: {help}"
        );
    }
    assert_eq!(
        oath_runtime::interruption::CONTINUE_WITHIN,
        std::time::Duration::from_secs(60 * 60)
    );
    assert_eq!(oath_runtime::interruption::AUTOMATIC_LIMIT, 3);
    let resume = session_help("resume")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for said in [
        "under an hour",
        "fewer than three times in a row",
        "waits for this command",
        "same codes as a prompt",
    ] {
        assert!(
            resume.contains(said),
            "oath session resume lacks {said:?}: {resume}"
        );
    }
}

// What the walk calls a citation, and what it does not.
#[test]
fn a_citation_is_told_from_plain_words() {
    for cited in [
        "see `13` §25",
        "see §25",
        "see `13`",
        "SEC-009 holds",
        "EVT-012 holds",
        "INF-007 holds",
        "as `INV-004` says",
        "baseline IMP-007's mode",
        "Milestone 3",
        "the memo's rule",
        "the design notes §5",
        "(`ADR-015`)",
    ] {
        assert!(cites(cited).is_some(), "{cited}");
    }
    for plain in [
        "at most 16 folders",
        "Remember, correct and forget what the agent knows: memory",
        "the memos of a meeting",
        "the milestone of a project",
        "Milestones are not named here",
        "`--context-limit` and `--output-limit`",
    ] {
        assert!(cites(plain).is_none(), "{plain}");
    }
}

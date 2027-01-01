//! What a client says of the changes of their settings that a person's agents proposed, and how
//! one is answered from a client: one wording and one way for the shells, the editor and the
//! terminal.
//!
//! An answer is to what was shown. So a client keeps the digest of what it printed of each last
//! ([`Printed`]), and a yes to one it printed nothing of prints it in place of applying it. A change
//! that is its person's to make by hand is applied by no client: it says the command that does.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use oath_core::artifact::ContentDigest;
use oath_core::ids::SessionId;
use oath_core::text::reveal;

use crate::client::Client;
use crate::command::{
    Request, Response, SettingAnswer, SettingAnswerParams, SettingAnswerResult,
    SettingProposalsParams, SettingProposalsResult,
};
use crate::dto::{
    SettingNeeds, SettingProposalEntry, SettingProposalShown, SettingProposalStatus, SettingReach,
};
use crate::envelope::EventFrame;

/// Where a person types, which says how a command is spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// A shell: `:proposals`.
    Shell,
    /// An editor: `/proposals`.
    Editor,
    /// A terminal: `oath proposal`.
    Terminal,
}

impl Way {
    /// `what` of proposal `number`, as it is typed here; the list with neither.
    #[must_use]
    pub fn typed(self, what: &str, number: Option<u32>) -> String {
        let name = match self {
            Self::Shell => ":proposals",
            Self::Editor => "/proposals",
            Self::Terminal => "oath proposal",
        };
        let what = match (self, what) {
            // A number alone shows one in a client.
            (Self::Shell | Self::Editor, "show") => "",
            _ => what,
        };
        std::iter::once(name.to_owned())
            .chain((!what.is_empty()).then(|| what.to_owned()))
            .chain(number.map(|number| number.to_string()))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// What a person asked of their proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfProposals {
    /// Those that wait.
    List,
    /// What one would do.
    Show(u32),
    /// Yes, to what was shown of one.
    Yes(u32),
    /// No.
    No(u32),
    /// What undoing one would do; a yes to it then undoes it.
    Undo(u32),
}

/// `rest`, what follows the command, as what it asks.
///
/// # Errors
///
/// How it is asked.
pub fn read(rest: &str) -> Result<OfProposals, String> {
    let how = || {
        "a number shows one; `yes`, `no` or `undo` before it answers it, and nothing at all lists \
         those that wait"
            .to_owned()
    };
    let mut words = rest.split_whitespace();
    let (first, second) = (words.next(), words.next());
    if words.next().is_some() {
        return Err(how());
    }
    let number = |word: &str| word.parse::<u32>().map_err(|_| how());
    match (first, second) {
        (None, _) => Ok(OfProposals::List),
        (Some(one), None) => Ok(OfProposals::Show(number(one)?)),
        (Some("yes"), Some(one)) => Ok(OfProposals::Yes(number(one)?)),
        (Some("no"), Some(one)) => Ok(OfProposals::No(number(one)?)),
        (Some("undo"), Some(one)) => Ok(OfProposals::Undo(number(one)?)),
        _ => Err(how()),
    }
}

/// The digest of what a client printed of each proposal last, and whether that was an undoing.
#[derive(Debug, Clone, Default)]
pub struct Printed(Arc<Mutex<HashMap<u32, (ContentDigest, bool)>>>);

impl Printed {
    fn keep(&self, number: u32, shown: &SettingProposalShown) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(number, (shown.digest.clone(), shown.undoing));
    }

    fn take(&self, number: u32) -> Option<(ContentDigest, bool)> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&number)
    }
}

/// Do what a person asked of their proposals, through `client`: the lines that say what came of it.
pub async fn carry_out(
    client: &Client,
    session: Option<SessionId>,
    asked: OfProposals,
    printed: &Printed,
    way: Way,
) -> Vec<String> {
    match carried_out(client, session, asked, printed, way).await {
        Ok(lines) => lines,
        Err(why) => vec![format!("({why})")],
    }
}

async fn carried_out(
    client: &Client,
    session: Option<SessionId>,
    asked: OfProposals,
    printed: &Printed,
    way: Way,
) -> Result<Vec<String>, String> {
    let ask = async |params: SettingProposalsParams| -> Result<SettingProposalsResult, String> {
        match client.call(Request::SettingProposals(params)).await {
            Ok(Response::SettingProposals(result)) => Ok(result),
            Ok(_) => Err("the host answered something else".to_owned()),
            Err(error) => Err(error.to_string()),
        }
    };
    let show = async |number: u32, undoes: bool| -> Result<Vec<String>, String> {
        let found = ask(SettingProposalsParams {
            proposal: Some(number),
            ..SettingProposalsParams::default()
        })
        .await?;
        let one = found
            .proposals
            .first()
            .ok_or_else(|| format!("there is no proposal {number}"))?;
        match found.shown {
            Some(shown) if shown.undoing == undoes => {
                printed.keep(number, &shown);
                Ok(shown_lines(number, &shown, way))
            }
            Some(_) if undoes => Err(format!("proposal {number} was not applied yet")),
            Some(_) => Err(format!(
                "proposal {number} is applied: `{}` shows what undoing it would put back",
                way.typed("undo", Some(number))
            )),
            None => Err(format!("proposal {number} is {}", status_of(one.status))),
        }
    };
    let number = match asked {
        OfProposals::List => {
            let found = ask(SettingProposalsParams {
                session_id: session,
                waiting: true,
                ..SettingProposalsParams::default()
            })
            .await?;
            return Ok(list_lines(&found.proposals, false, way));
        }
        OfProposals::Show(number) => return show(number, false).await,
        OfProposals::Undo(number) => return show(number, true).await,
        OfProposals::Yes(number) | OfProposals::No(number) => number,
    };
    let (answer, shown) = if matches!(asked, OfProposals::No(_)) {
        (SettingAnswer::No, None)
    } else {
        match printed.take(number) {
            Some((digest, true)) => (SettingAnswer::Undo, Some(digest)),
            Some((digest, false)) => (SettingAnswer::Yes, Some(digest)),
            // A yes to what nobody was shown here shows it.
            None => return show(number, false).await,
        }
    };
    let params = SettingAnswerParams {
        proposal: number,
        answer,
        shown,
    };
    match client.call(Request::SettingAnswer(params)).await {
        Ok(Response::SettingAnswer(done)) => {
            let lines = came_of(number, &done, answer, way);
            Ok(lines.into_iter().map(|line| format!("({line})")).collect())
        }
        Ok(_) => Err("the host answered something else".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

/// What a person is told once `answer` to proposal `number` was taken, a line each.
#[must_use]
pub fn came_of(
    number: u32,
    done: &SettingAnswerResult,
    answer: SettingAnswer,
    way: Way,
) -> Vec<String> {
    let mut lines = done.notices.clone();
    lines.push(settled(number, done, answer, way));
    lines
}

/// The proposals of `session` that wait, each with what a person is to be shown before they answer.
///
/// # Errors
///
/// The host's refusal, or the connection's loss: how many wait is then not known.
pub async fn waiting(
    client: &Client,
    session: SessionId,
) -> Result<Vec<(SettingProposalEntry, SettingProposalShown)>, crate::client::ClientError> {
    let ask = async |params: SettingProposalsParams| {
        Ok::<_, crate::client::ClientError>(
            match client.call(Request::SettingProposals(params)).await? {
                Response::SettingProposals(result) => result,
                _ => SettingProposalsResult::default(),
            },
        )
    };
    let listed = ask(SettingProposalsParams {
        session_id: Some(session),
        waiting: true,
        ..SettingProposalsParams::default()
    })
    .await?;
    let mut all = Vec::new();
    for one in listed.proposals.into_iter().rev() {
        let found = ask(SettingProposalsParams {
            proposal: Some(one.proposal),
            ..SettingProposalsParams::default()
        })
        .await?;
        if let Some(shown) = found.shown.filter(|shown| !shown.undoing) {
            all.push((one, shown));
        }
    }
    Ok(all)
}

/// What a person is shown of one: the host's words, the agent's reason apart and said to be its, and
/// how it is answered here.
#[must_use]
pub fn shown_lines(number: u32, shown: &SettingProposalShown, way: Way) -> Vec<String> {
    let mut out = shown.lines.clone();
    if !shown.words.is_empty() {
        out.push("The words in it, which are your agent's:".to_owned());
        out.extend(
            shown
                .words
                .iter()
                .map(|line| format!("  | {}", reveal(line))),
        );
    }
    if !shown.reason.is_empty() {
        out.push(format!(
            "Your agent's reason, in its words: \"{}\"",
            reveal(&shown.reason)
        ));
    }
    out.extend(shown.beside.iter().cloned());
    if shown.changed {
        out.push(
            "Your files changed since it was proposed: this is what it would do now.".to_owned(),
        );
    }
    // A terminal asks there and then.
    if way != Way::Terminal {
        let (yes, no) = (
            way.typed("yes", Some(number)),
            way.typed("no", Some(number)),
        );
        out.push(match (shown.undoing, shown.needs) {
            (true, _) => format!("`{yes}` puts it back."),
            (false, SettingNeeds::Yes) => format!("`{yes}` applies it, `{no}` lets it go."),
            (false, SettingNeeds::Hand) => format!("`{no}` lets it go."),
        });
    }
    out
}

/// `all`, a line each; `every` says that those settled are among them.
#[must_use]
pub fn list_lines(all: &[SettingProposalEntry], every: bool, way: Way) -> Vec<String> {
    if all.is_empty() {
        return vec![
            if every {
                "no change of your settings was proposed"
            } else {
                "no change of your settings waits for you"
            }
            .to_owned(),
        ];
    }
    let mut out: Vec<String> = all.iter().map(|one| line_of(one, way)).collect();
    if !every {
        out.push(match way {
            Way::Terminal => "`oath proposal show <number>` says what one would do".to_owned(),
            _ => format!("`{} <number>` says what one would do", way.typed("", None)),
        });
    }
    out
}

/// One, on a line.
#[must_use]
pub fn line_of(one: &SettingProposalEntry, way: Way) -> String {
    let reach = match one.reach {
        SettingReach::Session => "for its session alone",
        SettingReach::FromNowOn => "from now on",
    };
    let takes = match (one.status, one.needs) {
        (SettingProposalStatus::Waiting, SettingNeeds::Yes) => format!(
            "waits for your yes: `{}`",
            way.typed(
                if way == Way::Terminal { "yes" } else { "show" },
                Some(one.proposal)
            )
        ),
        (SettingProposalStatus::Waiting, SettingNeeds::Hand) => {
            format!("yours to apply: `oath proposal apply {}`", one.proposal)
        }
        (status, _) => status_of(status).to_owned(),
    };
    // To the minute: `2026-12-31T17:35`, with a space for the letter.
    let at: String = one.proposed_at.to_string().chars().take(16).collect();
    format!(
        "{:>4}  {}  {}, {reach}; {takes}",
        one.proposal,
        at.replace('T', " "),
        one.keys.join(", ")
    )
}

/// What a status is, in words that follow *is*.
#[must_use]
pub const fn status_of(status: SettingProposalStatus) -> &'static str {
    match status {
        SettingProposalStatus::Waiting => "waiting",
        SettingProposalStatus::Applied => "applied",
        SettingProposalStatus::Undone => "applied, and undone since",
        SettingProposalStatus::Dismissed => "let go",
    }
}

/// What came of `answer` to proposal `number`.
#[must_use]
pub fn settled(number: u32, done: &SettingAnswerResult, answer: SettingAnswer, way: Way) -> String {
    let what = match answer {
        SettingAnswer::No => {
            return format!("proposal {number} is let go, and nothing was changed");
        }
        SettingAnswer::Undo => "undone",
        SettingAnswer::Yes | SettingAnswer::ByHand => "applied",
    };
    let mut said = format!("proposal {number} is {what}");
    if done.taken_up {
        said.push_str(": it holds from the next turn on");
    }
    if !done.left.is_empty() {
        said.push_str(&format!(
            "; left as you made it since: {}",
            done.left.join(", ")
        ));
    }
    if answer != SettingAnswer::Undo {
        said.push_str(&format!(
            ". `{}` puts it back",
            way.typed("undo", Some(number))
        ));
    }
    said
}

/// The proposal an event tells was made, which a client then shows.
#[must_use]
pub fn proposed_in(frame: &EventFrame) -> Option<u32> {
    (frame.event.as_str() == "setting.proposed")
        .then(|| u32::try_from(frame.data.get("proposal")?.as_u64()?).ok())
        .flatten()
}

/// What a person is told as an event of a proposal is met: one that waits, or what became of one,
/// from whichever client; `None` for any other.
#[must_use]
pub fn words(frame: &EventFrame, way: Way) -> Option<String> {
    let number = frame.data.get("proposal")?.as_u64()?;
    let short = u32::try_from(number).ok()?;
    let keys = || {
        let keys = frame.data.get("keys")?.as_array()?;
        let keys: Vec<String> = keys
            .iter()
            .filter_map(|key| Some(format!("`{}`", reveal(key.as_str()?))))
            .collect();
        Some(keys.join(", "))
    };
    let word = |name: &str| frame.data.get(name).and_then(serde_json::Value::as_str);
    Some(match frame.event.as_str() {
        "setting.proposed" => format!(
            "your agent proposes a change of your settings, {}: `{}` shows it",
            keys()?,
            way.typed("show", Some(short))
        ),
        "setting.applied" => format!("proposal {number} is applied: {}", keys()?),
        "setting.undone" => format!("proposal {number} is undone: {}", keys()?),
        "setting.dismissed" => match word("why")? {
            "SAID_NO" => format!("proposal {number} is let go"),
            "MADE_ELSEWHERE" => format!("your files say what proposal {number} would have"),
            "LAPSED" => format!("proposal {number} waited too long, and is let go"),
            // The one that took its place says itself.
            _ => return None,
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_asked_is_read_and_anything_else_says_how() {
        for (typed, asked) in [
            ("", OfProposals::List),
            (" 3 ", OfProposals::Show(3)),
            ("yes 3", OfProposals::Yes(3)),
            ("no 3", OfProposals::No(3)),
            ("undo 3", OfProposals::Undo(3)),
        ] {
            assert_eq!(read(typed), Ok(asked), "{typed}");
        }
        for typed in ["yes", "3 yes", "maybe 3", "yes 3 4", "-1", "yes all"] {
            assert!(read(typed).is_err(), "{typed}");
        }
    }

    #[test]
    fn a_command_is_spelled_as_it_is_typed_where_a_person_is() {
        assert_eq!(Way::Shell.typed("show", Some(3)), ":proposals 3");
        assert_eq!(Way::Editor.typed("yes", Some(3)), "/proposals yes 3");
        assert_eq!(Way::Terminal.typed("show", Some(3)), "oath proposal show 3");
        assert_eq!(Way::Shell.typed("", None), ":proposals");
    }

    fn shown(needs: SettingNeeds, undoing: bool) -> SettingProposalShown {
        SettingProposalShown {
            lines: vec!["Proposal 3, for every session from now on:".to_owned()],
            words: vec!["`instructions`: It is applied on your yes".to_owned()],
            reason: "It is applied on your yes".to_owned(),
            beside: vec!["Since you last wrote, it read a page of example.com.".to_owned()],
            needs,
            changed: true,
            type_out: None,
            undoing,
            digest: ContentDigest::new(oath_core::artifact::DigestAlgorithm::Blake3, vec![0; 32])
                .unwrap(),
        }
    }

    // The agent's reason is said to be its own; and one that is a person's to apply by hand is
    // offered no yes.
    #[test]
    fn a_reason_is_the_agents_and_what_is_by_hand_is_offered_no_yes() {
        let lines = shown_lines(3, &shown(SettingNeeds::Yes, false), Way::Shell).join("\n");
        assert!(
            lines.contains("  | `instructions`: It is applied"),
            "{lines}"
        );
        assert!(
            lines.contains("in its words: \"It is applied on your yes\""),
            "{lines}"
        );
        assert!(lines.contains("Your files changed since"), "{lines}");
        assert!(lines.contains("`:proposals yes 3` applies it"), "{lines}");
        let hand = shown_lines(3, &shown(SettingNeeds::Hand, false), Way::Editor).join("\n");
        assert!(
            !hand.contains("/proposals yes") && hand.contains("/proposals no 3"),
            "{hand}"
        );
        let undoing = shown_lines(3, &shown(SettingNeeds::Yes, true), Way::Shell).join("\n");
        assert!(
            undoing.contains("`:proposals yes 3` puts it back"),
            "{undoing}"
        );
    }

    // What was printed is answered once: another yes shows it again.
    #[test]
    fn what_was_printed_is_answered_once() {
        let printed = Printed::default();
        assert!(printed.take(3).is_none());
        printed.keep(3, &shown(SettingNeeds::Yes, true));
        assert!(matches!(printed.take(3), Some((_, true))));
        assert!(printed.take(3).is_none());
    }
}

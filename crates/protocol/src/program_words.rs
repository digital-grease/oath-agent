//! What a client says of an agent program's work: one wording for every client,
//! each program under its own name, since it works beside whatever else its
//! session does.
//!
//! A person speaks to a program from each client, by a command each spells in its
//! own way, so what names that command is given it.

use oath_core::ids::ProgramTaskId;
use oath_core::text::{reveal, reveal_keeping_lines};
use serde_json::Value;

use crate::command::ProgramGoingOn;
use crate::dto::{
    ProgramGoesOnName, ProgramLimitsSummary, ProgramPauseName, ProgramPauseSummary, ProgramReached,
    ProgramTaskState, ProgramTaskSummary, ProgramUseSummary,
};
use crate::envelope::EventFrame;

/// The most of what an unread result says shown in a list, in characters.
const SUMMARY: usize = 300;

/// A count of tokens as a person reads it: `900`, `1.2k`, `3.4M`.
fn tokens(count: u64) -> String {
    let short = |unit: u64, name: &str| {
        let tenths = count.saturating_mul(10) / unit;
        if tenths >= 100 {
            format!("{}{name}", tenths / 10)
        } else {
            format!("{}.{}{name}", tenths / 10, tenths % 10)
        }
    };
    match count {
        0..1_000 => count.to_string(),
        1_000..1_000_000 => short(1_000, "k"),
        _ => short(1_000_000, "M"),
    }
}

/// How a program's task is called in what a person reads, and names it by: its
/// program's name and the end of its identity, since one program may be at work
/// on several.
#[must_use]
pub fn label(program: &str, task: &ProgramTaskId) -> String {
    format!("{} …{}", reveal(program), oath_core::ids::short_form(task))
}

/// The label of the program whose work `frame` is, if it is one's.
fn label_of(frame: &EventFrame) -> Option<String> {
    let task: ProgramTaskId = frame.data.get("program_task_id")?.as_str()?.parse().ok()?;
    Some(label(frame.data.get("program")?.as_str()?, &task))
}

/// What a line about a call begins with: the label of the program that made it,
/// or nothing for an agent's.
#[must_use]
pub fn whose(frame: &EventFrame) -> String {
    label_of(frame).map_or_else(String::new, |label| format!("{label}: "))
}

/// Which of `tasks` a person means by `named`, the end of its identity or the
/// whole, or, where it is no such name, `None`: what they typed is then words.
#[must_use]
pub fn named(tasks: &[(ProgramTaskId, String)], named: &str) -> Option<ProgramTaskId> {
    let named = named.trim_start_matches('…').to_ascii_lowercase();
    if named.len() < 4 {
        return None;
    }
    let mut meant = tasks.iter().filter(|(id, _)| {
        id.to_string() == named
            || (named.chars().all(|c| c.is_ascii_hexdigit())
                && id.to_string().replace('-', "").ends_with(&named))
    });
    match (meant.next(), meant.next()) {
        (Some((id, _)), None) => Some(*id),
        _ => None,
    }
}

/// How a client's person speaks to a program there, and has a task of one go on,
/// as they type it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Typed {
    /// What they say follows it, after which program where there are several.
    pub tell: &'static str,
    /// The task that goes on follows it, and what it goes on with.
    pub resume: &'static str,
    /// What lets a session's routing choose again; empty where a client has a control of its own
    /// for that.
    pub unpin: &'static str,
}

impl Typed {
    /// In a shell.
    pub const SHELL: Self = Self {
        tell: ":tell",
        resume: ":programs resume",
        unpin: ":unpin",
    };
    /// In an editor.
    pub const EDITOR: Self = Self {
        tell: "/tell",
        resume: "/programs resume",
        unpin: "",
    };
    /// At a terminal.
    pub const TERMINAL: Self = Self {
        tell: "oath agents tell <its task>",
        resume: "oath agents resume",
        unpin: "oath session unpin",
    };
}

/// The first word of `text`, and the rest.
fn first_word(text: &str) -> (&str, &str) {
    let text = text.trim();
    text.split_once(char::is_whitespace)
        .map_or((text, ""), |(first, rest)| (first, rest.trim()))
}

/// Which of `programs` is meant by `rest`, which may begin by naming one, and
/// what is left of it: the one it names, or the only one there is. `how` is what
/// is typed where one is named.
fn meant<'a>(
    programs: &[(ProgramTaskId, String)],
    rest: &'a str,
    how: &str,
) -> Result<(ProgramTaskId, &'a str), String> {
    let rest = rest.trim();
    let (first, after) = first_word(rest);
    match (named(programs, first), programs) {
        (Some(task), _) => Ok((task, after)),
        (None, []) => Err("no agent program of this session is at work or paused".to_owned()),
        (None, [(only, _)]) => Ok((*only, rest)),
        (None, several) => {
            let named: Vec<String> = several
                .iter()
                .map(|(task, program)| label(program, task))
                .collect();
            Err(format!(
                "say which, by the end of its name: {}; `{how}`",
                named.join(", ")
            ))
        }
    }
}

/// Which of `programs` a person speaks to by `rest`, what they wrote after
/// `tell`, and what they say: the one its first word names, or the only one
/// there is.
///
/// # Errors
///
/// Returns what to tell them where there is none, several and none named, or
/// nothing said.
pub fn spoken_to(
    programs: &[(ProgramTaskId, String)],
    rest: &str,
    tell: &str,
) -> Result<(ProgramTaskId, String), String> {
    let (task, words) = meant(programs, rest, &format!("{tell} <which> <words>"))?;
    if words.is_empty() {
        return Err(format!(
            "say something to it: `{tell} [<program's task>] <words>`"
        ));
    }
    Ok((task, words.to_owned()))
}

/// What a person asks of the programs at work in their session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfPrograms {
    /// To see what each is at.
    List,
    /// That a task go on where it stopped, with this.
    Resume(ProgramTaskId, Box<ProgramGoingOn>),
    /// That a task end.
    Cancel(ProgramTaskId),
}

/// What a task may go on with, as a person writes each: the same here as at a
/// terminal.
pub const GOING_ON: &[(&str, &str)] = &[
    ("--minutes", "<n>"),
    ("--tokens", "<n>"),
    ("--plan-percent", "<n>"),
    ("--past-plan-tokens", "<n>"),
    ("--cost", "<amount and currency>"),
    ("--model", "<name>"),
    ("--effort", "<name>"),
    ("--when-plan-returns", ""),
    ("--say", "<words>"),
];

/// What `rest`, written after `name`, asks of `programs`.
///
/// # Errors
///
/// Returns what to tell the person where it asks for nothing that can be done.
pub fn of_programs(
    programs: &[(ProgramTaskId, String)],
    rest: &str,
    name: &str,
) -> Result<OfPrograms, String> {
    let (what, rest) = first_word(rest);
    match what {
        "" => Ok(OfPrograms::List),
        "resume" => {
            let (task, with) = meant(programs, rest, &format!("{name} resume <which>"))?;
            Ok(OfPrograms::Resume(task, Box::new(going_on(with)?)))
        }
        "cancel" => {
            let (task, more) = meant(programs, rest, &format!("{name} cancel <which>"))?;
            if more.is_empty() {
                Ok(OfPrograms::Cancel(task))
            } else {
                Err(format!(
                    "{:?} names no agent program of this session at work or paused",
                    reveal(more)
                ))
            }
        }
        other => Err(format!(
            "{:?} is nothing to do with them: `{name}` lists them, `{name} resume [<which>]` has \
             one go on and `{name} cancel [<which>]` ends one",
            reveal(other)
        )),
    }
}

/// What `written`, a person's own flags, has a task go on with.
fn going_on(written: &str) -> Result<ProgramGoingOn, String> {
    let mut with = ProgramGoingOn::default();
    let mut rest = written.trim();
    while !rest.is_empty() {
        let (flag, after) = first_word(rest);
        // `--minutes=10` is `--minutes 10`.
        let (flag, after) = match flag.split_once('=') {
            Some((flag, _)) => (flag, rest[flag.len() + 1..].trim()),
            None => (flag, after),
        };
        if !GOING_ON.iter().any(|(name, _)| *name == flag) {
            let all: Vec<String> = GOING_ON
                .iter()
                .map(|(name, takes)| format!("`{}`", format!("{name} {takes}").trim()))
                .collect();
            return Err(format!(
                "{:?} is nothing it can go on with: {}",
                reveal(flag),
                all.join(", ")
            ));
        }
        rest = after;
        match flag {
            "--when-plan-returns" => with.when_plan_returns = true,
            // All that is left of the line.
            "--say" => {
                with.say = Some(unquoted(rest).to_owned()).filter(|say| !say.is_empty());
                if with.say.is_none() {
                    return Err("`--say` takes what to tell it".to_owned());
                }
                rest = "";
            }
            "--cost" => {
                let (amount, after) = value(rest, flag)?;
                // An amount and its currency are two words.
                let (currency, further) = first_word(after);
                let (cost, after) = if amount.contains(char::is_whitespace)
                    || currency.is_empty()
                    || currency.starts_with("--")
                {
                    (amount.to_owned(), after)
                } else {
                    (format!("{amount} {currency}"), further)
                };
                let cost: oath_core::program_agent::ProgramCost =
                    cost.parse().map_err(|why| format!("`--cost`: {why}"))?;
                with.more_cost = Some(cost.to_string());
                rest = after;
            }
            _ => {
                let (value, after) = value(rest, flag)?;
                rest = after;
                match flag {
                    "--minutes" => {
                        with.more_time_ms = Some(u64::from(number::<u32>(value, flag)?) * 60_000);
                    }
                    "--tokens" => with.more_tokens = Some(number(value, flag)?),
                    "--plan-percent" => with.more_plan_percent = Some(number(value, flag)?),
                    "--past-plan-tokens" => {
                        with.more_past_plan_tokens = Some(number(value, flag)?);
                    }
                    "--model" => with.model = Some(value.to_owned()),
                    _ => with.effort = Some(value.to_owned()),
                }
            }
        }
    }
    Ok(with)
}

/// What `flag` is given at the beginning of `rest`, a word or words in double
/// quotes, and what follows it.
fn value<'a>(rest: &'a str, flag: &str) -> Result<(&'a str, &'a str), String> {
    let (value, after) = match rest.strip_prefix('"').and_then(|rest| rest.split_once('"')) {
        Some((quoted, after)) => (quoted.trim(), after.trim()),
        None => first_word(rest),
    };
    if value.is_empty() || value.starts_with("--") {
        return Err(format!("`{flag}` takes a value after it"));
    }
    Ok((value, after))
}

fn number<T: std::str::FromStr>(value: &str, flag: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("`{flag}` takes a whole number, not {:?}", reveal(value)))
}

/// `text` without the double quotes around the whole of it, if it has them.
fn unquoted(text: &str) -> &str {
    text.strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .unwrap_or(text)
        .trim()
}

/// A `program_task.*` frame in words, for a client whose person types `typed`; `None` for one that says nothing a person is not told
/// otherwise.
#[must_use]
pub fn words(frame: &EventFrame, typed: Typed) -> Option<String> {
    let field = |name: &str| frame.data.get(name).and_then(Value::as_str);
    let label = label_of(frame).unwrap_or_else(|| "an agent program".to_owned());
    let under = |text: &str| {
        let text = reveal_keeping_lines(text.trim());
        text.replace('\n', "\n    ")
    };
    let said = |content: Option<&Value>| {
        content
            .and_then(|content| content.get("text").or_else(|| content.get("preview")))
            .and_then(Value::as_str)
            .map(under)
    };
    Some(match frame.event.as_str() {
        "program_task.created" => {
            format!(
                "  {label} has a task{}",
                if frame.data.get("continues").is_some_and(|c| !c.is_null()) {
                    ", to put its work right".to_owned()
                } else {
                    field("role").map_or_else(String::new, |role| {
                        format!(", as {}", role.to_ascii_lowercase())
                    })
                }
            ) + &field("objective")
                .map_or_else(String::new, |objective| format!(": {}", reveal(objective)))
                + &frame
                    .data
                    .get("not_run")
                    .and_then(Value::as_array)
                    .map(|names| names.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                    .filter(|names| !names.is_empty())
                    .map_or_else(String::new, |names| {
                        format!(
                            "\n    what this project sets for it is not started here: {}",
                            reveal(&names.join(", "))
                        )
                    })
        }
        "program_task.started" => match frame.data.get("run").and_then(Value::as_u64) {
            Some(run) if run > 1 => format!("  {label} goes on"),
            _ => return None,
        },
        "program_task.conversation.opened" => {
            let model = field("model")?;
            format!(
                "  {label} is at work, with {}{}",
                reveal(model),
                field("effort").map_or_else(String::new, |effort| format!(
                    " at {} effort",
                    reveal(effort)
                ))
            )
        }
        "program_task.said" => format!("  {label}: {}", said(frame.data.get("content"))?),
        "program_task.planned" => {
            let mut lines = format!("  {label} plans:");
            for entry in frame.data.get("entries")?.as_array()? {
                let mark = match entry.get("status").and_then(Value::as_str) {
                    Some("COMPLETED") => "x",
                    Some("IN_PROGRESS") => ">",
                    _ => " ",
                };
                lines.push_str(&format!(
                    "\n    [{mark}] {}",
                    reveal(entry.get("title")?.as_str()?)
                ));
            }
            lines
        }
        "program_task.step.began" => format!("  {label}: {}", reveal(field("title")?)),
        "program_task.step.ended" => {
            let is = |name: &str| frame.data.get(name).and_then(Value::as_bool) == Some(true);
            match (is("failed"), is("began")) {
                (true, _) => format!("  {label}: {} (failed)", reveal(field("title")?)),
                (false, false) => format!("  {label}: {}", reveal(field("title")?)),
                // Shown as it began, and done as expected.
                (false, true) => return None,
            }
        }
        "program_task.message.received" => {
            // The host's own words of a pause or an end, which each has its line.
            if frame.data.get("from_host").and_then(Value::as_bool) == Some(true) {
                return None;
            }
            let body = under(field("body")?);
            match field("type") {
                Some("QUESTION") => format!(
                    "? {label} asks: {body}\n    (whoever gave it the task answers it, or you: \
                     `{} <answer>`)",
                    typed.tell
                ),
                Some("BLOCKED") => format!("  {label} is blocked: {body}"),
                _ => format!("  {label} says: {body}"),
            }
        }
        "program_task.message.sent" => format!("  to {label}: {}", under(field("body")?)),
        "program_task.person_message.sent" => {
            format!("> to {label}: {}", said(frame.data.get("content"))?)
        }
        "program_task.paused" => {
            let pause: ProgramPauseSummary =
                serde_json::from_value(frame.data.get("pause")?.clone()).ok()?;
            let task = field("program_task_id")?;
            format!("  {label} is paused: {}", pause_words(&pause, task, typed))
        }
        "program_task.extended" => match field("goes_on") {
            Some("WHEN_IT_RETURNS") => {
                format!("  {label} goes on by itself when its plan returns")
            }
            Some(_) => format!("  {label} is taken up again"),
            None => format!("  {label} was given more to work with"),
        },
        "program_task.ended" => {
            let state: ProgramTaskState =
                serde_json::from_value(frame.data.get("state")?.clone()).ok()?;
            let used: Option<ProgramUseSummary> = frame
                .data
                .get("used")
                .and_then(|used| serde_json::from_value(used.clone()).ok());
            let worked = frame.data.get("worked_ms").and_then(Value::as_u64);
            format!(
                "  {label} {}{}",
                state_words(state),
                used_words(worked.unwrap_or(0), used.as_ref(), None)
            )
        }
        _ => return None,
    })
}

/// What a paused task waits for, and what its person may do.
fn pause_words(pause: &ProgramPauseSummary, task: &str, typed: Typed) -> String {
    let Typed { tell, resume, .. } = typed;
    let named = task.parse().map_or_else(
        |_| task.to_owned(),
        |id: ProgramTaskId| oath_core::ids::short_form(&id),
    );
    let again = format!("`{resume} {named}");
    match pause.reason {
        ProgramPauseName::Question => {
            format!("it waits for the answer to its question: `{tell} <answer>` gives it one")
        }
        ProgramPauseName::HostStopped => {
            format!("its host stopped as it worked; {again}` has it go on")
        }
        ProgramPauseName::PlanSpent => {
            let until = pause.until.map_or_else(String::new, |until| {
                format!(" until {}", until.to_rfc3339())
            });
            if pause.goes_on == Some(ProgramGoesOnName::WhenItReturns) {
                format!("its plan has nothing left{until}, when it goes on by itself")
            } else {
                format!(
                    "its plan has nothing left{until}; {again} --when-plan-returns` has it go on \
                     by itself then, `--model <another>` now"
                )
            }
        }
        ProgramPauseName::OutOfTime => {
            format!("it has used its time; {again} --minutes <n>` gives it more")
        }
        ProgramPauseName::BudgetSpent => format!(
            "it has used what its task may; {again} --tokens <n>`, `--plan-percent <n>`, \
             `--past-plan-tokens <n>` or `--cost <n>` gives it more"
        ),
        ProgramPauseName::SessionPaused => {
            "its session is paused, and it goes on when that does".to_owned()
        }
    }
}

const fn state_words(state: ProgramTaskState) -> &'static str {
    match state {
        ProgramTaskState::Waiting => "waits its turn",
        ProgramTaskState::Running => "is at work",
        ProgramTaskState::Paused => "is paused",
        ProgramTaskState::Finished => "finished",
        ProgramTaskState::Failed => "failed",
        ProgramTaskState::OutOfTime => "ran out of time",
        ProgramTaskState::Cancelled => "was stopped",
        ProgramTaskState::Lost => "was lost with its host",
        ProgramTaskState::NotStarted => "was not begun",
    }
}

/// How long it worked and what it says it used, in parentheses: its tokens and
/// the share of its plan, beside their limits where it has any.
fn used_words(
    worked_ms: u64,
    used: Option<&ProgramUseSummary>,
    limits: Option<&ProgramLimitsSummary>,
) -> String {
    let mut parts = Vec::new();
    if worked_ms > 0 || limits.is_some() {
        let minutes = |ms: u64| match ms / 1_000 {
            seconds if seconds < 60 => format!("{seconds} s"),
            seconds => format!("{} min", seconds / 60),
        };
        parts.push(match limits {
            Some(limits) => format!(
                "worked {} of {}",
                minutes(worked_ms),
                minutes(limits.wall_time_ms)
            ),
            None => minutes(worked_ms),
        });
    }
    if let Some(used) = used {
        if used.input_tokens.is_some() || used.output_tokens.is_some() {
            parts.push(format!(
                "{} tokens in and {} out{}",
                tokens(used.input_tokens.unwrap_or(0)),
                tokens(used.output_tokens.unwrap_or(0)),
                limits
                    .and_then(|limits| limits.tokens)
                    .map_or_else(String::new, |most| format!(" of {}", tokens(most)))
            ));
        }
        if let Some(share) = used.plan_permille {
            parts.push(format!(
                "{}.{}% of a window of its plan{}",
                share / 10,
                share % 10,
                limits
                    .and_then(|limits| limits.plan_percent)
                    .map_or_else(String::new, |most| format!(" of {most}%"))
            ));
        }
        if let Some(past) = used.past_plan_tokens.filter(|past| *past > 0) {
            parts.push(format!("{} tokens past it", tokens(past)));
        }
        if let Some(cost) = &used.cost {
            let most = limits.and_then(|limits| limits.cost.as_ref());
            parts.push(format!(
                "{cost} by its own count{}",
                most.map_or_else(String::new, |most| format!(" of {most}"))
            ));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// A program's task as a list shows it: what it is at, what it asks, and what
/// it came to where nobody has read that yet; for a client whose person types
/// `typed`.
#[must_use]
pub fn lines(task: &ProgramTaskSummary, typed: Typed) -> Vec<String> {
    let label = label(&task.program, &task.program_task_id);
    let mut lines = vec![format!(
        "program   {label} {}{}: {}",
        state_words(task.state),
        used_words(task.worked_ms, task.used.as_ref(), Some(&task.limits)),
        reveal(&task.objective)
    )];
    if let Some(doing) = &task.doing {
        lines.push(format!("          now: {}", cut(doing)));
    }
    if let Some(pause) = &task.pause {
        lines.push(format!(
            "          {}",
            pause_words(pause, &task.program_task_id.to_string(), typed)
        ));
    }
    for question in &task.questions {
        lines.push(format!(
            "          asks: {}",
            reveal_keeping_lines(question.body.trim()).replace('\n', "\n                ")
        ));
    }
    if let Some(summary) = &task.summary {
        lines.push(format!("          {}", cut(summary)));
    }
    lines
}

/// The first of `text`, on one line.
fn cut(text: &str) -> String {
    let text = reveal(text);
    let mut line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > SUMMARY {
        line = line.chars().take(SUMMARY).collect();
        line.push('…');
    }
    line
}

/// What telling a program something came to, said to whoever told it.
#[must_use]
pub const fn reached(how: ProgramReached) -> &'static str {
    match how {
        ProgramReached::Now => "it has it, and goes on",
        ProgramReached::TakenUp => "it was paused, and is taken up again with it",
        ProgramReached::Later => "it has it as soon as it starts or listens again",
        ProgramReached::Ended => "it had ended by then, so it never had it",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProtocolVersion;
    use crate::event_name::PublicEvent;
    use serde_json::json;

    const TASK: &str = "program_task_018f2c1e-0000-7000-8000-00004f2a1c9b";

    fn frame(event: PublicEvent, mut data: Value) -> EventFrame {
        data["program"] = json!("antigravity");
        data["program_task_id"] = json!(TASK);
        EventFrame {
            protocol: ProtocolVersion::CURRENT.major,
            cursor: None,
            event,
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data,
        }
    }

    // What a program does is read under its own name, whatever else the session
    // does at the same time, and what this host says of its task is said once.
    #[test]
    fn what_a_program_does_is_under_its_own_name() {
        let label = label("antigravity", &TASK.parse().unwrap());
        for (event, data, expected) in [
            (
                PublicEvent::ProgramSaid,
                json!({"content": {"text": "Reading.\nThen writing."}}),
                Some(format!("  {label}: Reading.\n    Then writing.")),
            ),
            (
                PublicEvent::ProgramStepEnded,
                json!({"title": "cargo test", "kind": "EXECUTE", "failed": true}),
                Some(format!("  {label}: cargo test (failed)")),
            ),
            (
                PublicEvent::ProgramMessageReceived,
                json!({"type": "BLOCKED", "body": "x", "from_host": true}),
                None,
            ),
            (
                PublicEvent::ProgramTaskEnded,
                json!({"state": "FINISHED", "worked_ms": 125_000,
                       "used": {"input_tokens": 900, "output_tokens": 40, "plan_permille": 12}}),
                Some(format!(
                    "  {label} finished (2 min, 900 tokens in and 40 out, 1.2% of a window of its \
                     plan)"
                )),
            ),
        ] {
            assert_eq!(words(&frame(event, data), Typed::SHELL), expected);
        }
        let ran = frame(PublicEvent::ToolCallRequested, json!({"tool_name": "exec"}));
        assert_eq!(whose(&ran), format!("{label}: "));
    }

    // Words to a program are never taken for its name, nor a name for words.
    #[test]
    fn a_task_is_named_by_the_end_of_its_identity_alone() {
        let tasks = [(TASK.parse().unwrap(), "antigravity".to_owned())];
        for name in [TASK, "4f2a1c9b", "…4f2a1c9b", "1C9B"] {
            assert!(named(&tasks, name).is_some(), "{name}");
        }
        for words in ["9b", "beef", "green", "antigravity"] {
            assert!(named(&tasks, words).is_none(), "{words}");
        }
    }
    // One at work needs no naming; of several the person is told their names,
    // and saying nothing is not telling.
    #[test]
    fn a_person_speaks_to_the_one_they_name_or_the_only_one() {
        let one = (TASK.parse().unwrap(), "agy".to_owned());
        let other: ProgramTaskId = "program_task_018f2c1e-0000-7000-8000-0000deadbeef"
            .parse()
            .unwrap();
        let several = [one.clone(), (other, "own".to_owned())];
        let alone = &several[..1];
        let said = |programs, rest| spoken_to(programs, rest, "/tell");
        assert_eq!(said(alone, "try  again"), Ok((one.0, "try  again".into())));
        assert_eq!(
            said(&several, "deadbeef try again"),
            Ok((other, "try again".into()))
        );
        let which = said(&several, "try again").unwrap_err();
        assert!(
            which.contains(&label("agy", &one.0)) && which.contains("`/tell <which> <words>`"),
            "{which}"
        );
        assert!(
            said(&[], "try again")
                .unwrap_err()
                .contains("no agent program")
        );
        for nothing in ["", "  ", "4f2a1c9b"] {
            assert!(said(alone, nothing).unwrap_err().contains("say something"));
        }
    }

    // A person has a paused task go on, or ends one, where they are: with what
    // it goes on with written as at a terminal, and told what is not understood
    // rather than having it go on with something else.
    #[test]
    fn a_task_goes_on_with_what_its_person_writes_or_nothing_is_done() {
        let one = (TASK.parse().unwrap(), "agy".to_owned());
        let other: ProgramTaskId = "program_task_018f2c1e-0000-7000-8000-0000deadbeef"
            .parse()
            .unwrap();
        let several = [one.clone(), (other, "own".to_owned())];
        let alone = &several[..1];
        fn asks(programs: &[(ProgramTaskId, String)], rest: &str) -> Result<OfPrograms, String> {
            of_programs(programs, rest, ":programs")
        }
        let with = |written: &str| match asks(alone, &format!("resume {written}")).unwrap() {
            OfPrograms::Resume(task, with) if task == one.0 => *with,
            other => panic!("{other:?}"),
        };
        assert_eq!(asks(&several, " "), Ok(OfPrograms::List));
        assert_eq!(asks(alone, "cancel"), Ok(OfPrograms::Cancel(one.0)));
        assert_eq!(
            asks(&several, "cancel deadbeef"),
            Ok(OfPrograms::Cancel(other))
        );
        assert_eq!(with(""), ProgramGoingOn::default());
        assert_eq!(
            with(
                "4f2a1c9b --minutes=10 --tokens 5000 --plan-percent 3 --past-plan-tokens 7 --cost \
                 1.5 USD --model \"Big One\" --effort high --when-plan-returns --say leave --minutes \
                 alone"
            ),
            ProgramGoingOn {
                more_time_ms: Some(600_000),
                more_tokens: Some(5_000),
                more_plan_percent: Some(3),
                more_past_plan_tokens: Some(7),
                more_cost: Some("1.50 USD".to_owned()),
                model: Some("Big One".to_owned()),
                effort: Some("high".to_owned()),
                when_plan_returns: true,
                say: Some("leave --minutes alone".to_owned()),
            }
        );
        assert_eq!(
            with("--cost \"2 USD\"").more_cost,
            with("--cost 2 USD").more_cost
        );
        for (programs, rest, why) in [
            (&several[..], "resume", "`:programs resume <which>`"),
            (&several, "cancel --now", "`:programs cancel <which>`"),
            (alone, "cancel deadbeef", "names no agent program"),
            (&[], "resume", "no agent program"),
            (alone, "stop", "`:programs cancel [<which>]`"),
            (alone, "resume --hours 2", "`--minutes <n>`"),
            (alone, "resume --minutes", "takes a value"),
            (alone, "resume --minutes --tokens 3", "takes a value"),
            (alone, "resume --tokens many", "a whole number"),
            (alone, "resume --cost 3", "`--cost`"),
            (alone, "resume --say", "what to tell it"),
        ] {
            let told = asks(programs, rest).unwrap_err();
            assert!(told.contains(why), "{rest}: {told}");
        }
    }
}

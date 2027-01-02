//! The programs a session's agents keep running in the background, for their person: what
//! `process.list`, `process.look`, `process.act` and `process.type` carry, and how every client says
//! it.
//!
//! What one runs is said here alone, to an identified person whose session it is, and in no
//! session's snapshot, which whoever attaches is given. A look goes on from where the last one
//! ended, and may wait for more, so a client that follows one asks nothing while it is silent.
//!
//! What a person types may be a password. It is in the request and nowhere else: no event has it,
//! and it is never shown for debugging.

use oath_core::ids::{AgentId, ProcessId, ProgramTaskId, SessionId, short_form};
use oath_core::text::{reveal, reveal_keeping_lines};
use oath_core::time::Timestamp;
use serde::{Deserialize, Serialize};

/// The longest a look waits for more, in milliseconds.
pub const MAX_LOOK_WAIT_MS: u32 = 10_000;

/// The most of what was printed one look returns, in bytes.
pub const MAX_LOOK_BYTES: u32 = 64 * 1024;

/// The most typed at once, in bytes.
pub const MAX_TYPED_BYTES: usize = 64 * 1024;

/// Parameters for `process.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessListParams {
    /// The session whose agents keep them.
    pub session_id: SessionId,
}

/// Result of `process.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessListResult {
    /// Those that run, oldest first, and then the latest that ended, newest first.
    pub processes: Vec<KeptProcess>,
}

/// A program an agent keeps, or kept, running in the background.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KeptProcess {
    /// It.
    pub process_id: ProcessId,
    /// The agent in whose name it runs.
    pub agent_id: AgentId,
    /// What a worker was given to do, or an agent program's name; absent for the session's own
    /// agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    /// The agent program's task, where one keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<ProgramTaskId>,
    /// What it runs, as a person would type it.
    pub command: String,
    /// Since when.
    pub started_at: Timestamp,
    /// The last line it printed; empty where it printed none, or has ended and is held no more.
    #[serde(default)]
    pub last_line: String,
    /// How it ended, where it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<KeptEnd>,
}

/// How one ended, as the wire spells it. A deliberate copy of the domain's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeptEndState {
    /// By itself, or as it was asked to.
    Exited,
    /// It could not go on.
    Failed,
    /// Its host ended it.
    Cancelled,
    /// Its host died with it.
    Lost,
}

impl KeptEndState {
    /// The wire's for a domain status that is an end.
    #[must_use]
    pub const fn of(status: oath_core::process::ProcessStatus) -> Self {
        use oath_core::process::ProcessStatus as S;
        match status {
            S::Exited => Self::Exited,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
            S::Lost | S::Starting | S::Running | S::Waiting => Self::Lost,
        }
    }
}

/// How one ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KeptEnd {
    /// In a word.
    pub state: KeptEndState,
    /// Its exit code, where it exited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// When, where that is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
    /// Whether its person stopped it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_person: bool,
}

/// Parameters for `process.look`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessLookParams {
    /// Which.
    pub process_id: ProcessId,
    /// The byte to go on from, as the last look's `to`; the last that was printed where absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u64>,
    /// The most to return, in bytes, up to [`MAX_LOOK_BYTES`], which it is where absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most: Option<u32>,
    /// How long to wait for more than `from`, in milliseconds, up to [`MAX_LOOK_WAIT_MS`].
    #[serde(default)]
    pub wait_ms: u32,
}

/// Result of `process.look`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessLookResult {
    /// Where the text begins, in all it printed.
    pub from: u64,
    /// Where it ends: what the next look goes on from.
    pub to: u64,
    /// Both its streams as they came, whole characters alone.
    pub text: String,
    /// Bytes before it that are kept no longer.
    #[serde(default)]
    pub skipped: u64,
    /// Whether there is more to read now: a client that follows asks again at once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub more: bool,
    /// How it ended, said with the last there is to read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<KeptEnd>,
    /// Whether it is from the record of one no host holds: what was kept of its standard output
    /// and then of its standard error.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_record: bool,
}

/// What a person does to one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessAct {
    /// Ask it to end, and end it where it has not in five seconds.
    Stop,
    /// End it now.
    StopNow,
    /// Ctrl-C.
    Interrupt,
    /// A hang-up, which a server takes for reading its settings again.
    Reload,
}

/// Parameters for `process.act`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessActParams {
    /// Which.
    pub process_id: ProcessId,
    /// What to do.
    pub act: ProcessAct,
}

/// Result of `process.act`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessActResult {
    /// How it ended, where it has by then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<KeptEnd>,
}

/// Parameters for `process.type`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessTypeParams {
    /// Which.
    pub process_id: ProcessId,
    /// The words, up to [`MAX_TYPED_BYTES`].
    pub text: String,
    /// Whether a line's end follows them.
    #[serde(default)]
    pub line: bool,
    /// Whether they are a secret, to be taken out of what it prints from now on.
    #[serde(default)]
    pub secret: bool,
    /// Whether its input ends with them.
    #[serde(default)]
    pub close: bool,
}

impl std::fmt::Debug for ProcessTypeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessTypeParams")
            .field("process_id", &self.process_id)
            .field("bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// Result of `process.type`: it took the words in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessTypeResult {}

/// What a person asks of the programs their agents keep running.
#[derive(Clone, PartialEq, Eq)]
pub enum OfProcesses {
    /// To see each.
    List,
    /// To see what one prints.
    Show(ProcessId),
    /// To do something to one.
    Act(ProcessId, ProcessAct),
    /// To type to one, a line's end after it or not.
    Type(ProcessId, String, bool),
    /// To type a secret to one, which is then asked for apart.
    TypeHidden(ProcessId),
    /// To end its input.
    Close(ProcessId),
}

impl std::fmt::Debug for OfProcesses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::List => f.write_str("List"),
            Self::Show(id) => write!(f, "Show({id})"),
            Self::Act(id, act) => write!(f, "Act({id}, {act:?})"),
            Self::Type(id, text, line) => write!(f, "Type({id}, {} bytes, {line})", text.len()),
            Self::TypeHidden(id) => write!(f, "TypeHidden({id})"),
            Self::Close(id) => write!(f, "Close({id})"),
        }
    }
}

/// How one is named to a person, and named by them: what it runs and the end of its identity.
#[must_use]
pub fn label(kept: &KeptProcess) -> String {
    format!("{} …{}", command(kept), short_form(&kept.process_id))
}

/// What one runs, in a line.
#[must_use]
pub fn command(kept: &KeptProcess) -> String {
    /// A command line a person knows their program by. **Provisional.**
    const MOST: usize = 120;
    let said = reveal(&kept.command).into_owned();
    if said.chars().count() <= MOST {
        return said;
    }
    format!("{}…", said.chars().take(MOST).collect::<String>())
}

/// What `rest`, written after `name`, asks of `kept`.
///
/// # Errors
///
/// Returns what to tell the person where it asks for nothing that can be done.
pub fn of_processes(kept: &[KeptProcess], rest: &str, name: &str) -> Result<OfProcesses, String> {
    let rest = rest.trim();
    let (what, which) = first_word(rest);
    // `now` comes last, and is said of stopping alone.
    let acts = |act: ProcessAct| {
        let (which, now) = match which.rsplit_once(char::is_whitespace) {
            _ if which == "now" => ("", true),
            Some((which, "now")) => (which, true),
            _ => (which, false),
        };
        match (act, now) {
            (ProcessAct::Stop, true) => Ok((which, ProcessAct::StopNow)),
            (_, true) => Err("`now` is said of stopping alone".to_owned()),
            (act, false) => Ok((which, act)),
        }
    };
    let act = match what {
        "" => return Ok(OfProcesses::List),
        "stop" => acts(ProcessAct::Stop)?,
        "interrupt" => acts(ProcessAct::Interrupt)?,
        "reload" => acts(ProcessAct::Reload)?,
        "close" => return Ok(OfProcesses::Close(running(kept, which, name)?)),
        // As it was written, but for the space that parts it from the word.
        "type" => return typed(kept, after_a_word(rest), name),
        _ => return Ok(OfProcesses::Show(meant(kept, rest, name)?)),
    };
    Ok(OfProcesses::Act(running(kept, act.0, name)?, act.1))
}

/// What is to be typed, in `rest`: which by the end of its identity alone, since what was taken for
/// a name by mistake would be left out of what is sent, and what is sent cannot be taken back.
fn typed(kept: &[KeptProcess], rest: &str, name: &str) -> Result<OfProcesses, String> {
    let (first, _) = first_word(rest);
    let (id, mut words) = match by_identity(kept, first) {
        Some(one) if one.ended.is_some() => return Err(format!("{} has ended", label(one))),
        Some(one) => (one.process_id, after_a_word(rest)),
        None => (running(kept, "", name)?, rest),
    };
    let mut line = true;
    loop {
        let after = after_a_word(words);
        match first_word(words).0 {
            "--no-line" => line = false,
            "--hidden" if after.trim().is_empty() => return Ok(OfProcesses::TypeHidden(id)),
            "--hidden" => {
                return Err(format!(
                    "`{name} type --hidden` asks for it apart: say nothing after it, and change \
                     what you have just shown if it is a secret"
                ));
            }
            "--" => {
                words = after;
                break;
            }
            _ => break,
        }
        words = after;
    }
    if words.trim().is_empty() {
        return Err(format!(
            "say what to type: `{name} type [<which>] <words>`, or `--hidden` for a secret"
        ));
    }
    Ok(OfProcesses::Type(id, words.to_owned(), line))
}

/// The most of a line not finished yet that is kept, its latest. A program may print for ever with no
/// line's end.
///
/// **Provisional**: many screens of it.
const MOST_UNFINISHED: usize = 16 * 1024;

/// Which of `kept` `named` names, one that runs: nothing, where one alone does.
///
/// # Errors
///
/// Returns what to tell the person where it names none, or several.
pub fn running(kept: &[KeptProcess], named: &str, name: &str) -> Result<ProcessId, String> {
    let runs: Vec<&KeptProcess> = kept.iter().filter(|one| one.ended.is_none()).collect();
    if let Some(one) = by_identity(kept, named).filter(|one| one.ended.is_some()) {
        return Err(format!("{} has ended", label(one)));
    }
    one_of(&runs, named, name)
}

/// Which of `kept` `named` names, whether it runs or not: one that runs first.
///
/// # Errors
///
/// Returns what to tell the person where it names none, or several.
pub fn meant(kept: &[KeptProcess], named: &str, name: &str) -> Result<ProcessId, String> {
    if let Some(one) = by_identity(kept, named) {
        return Ok(one.process_id);
    }
    let (runs, ended): (Vec<&KeptProcess>, Vec<&KeptProcess>) =
        kept.iter().partition(|one| one.ended.is_none());
    if by_words(&runs, named).is_empty() {
        // The latest of its name.
        if let Some(one) = by_words(&ended, named).first() {
            return Ok(one.process_id);
        }
    }
    one_of(&runs, named, name)
}

/// The one of `kept` `named` is the end of the identity of, four digits or more, or the whole.
#[must_use]
pub fn by_identity<'a>(kept: &'a [KeptProcess], named: &str) -> Option<&'a KeptProcess> {
    let named = named.trim_start_matches('…').to_ascii_lowercase();
    if named.len() < 4 {
        return None;
    }
    let mut found = kept.iter().filter(|one| {
        let id = one.process_id.to_string();
        id == named
            || (named.chars().all(|c| c.is_ascii_hexdigit())
                && id.replace('-', "").ends_with(&named))
    });
    match (found.next(), found.next()) {
        (Some(one), None) => Some(one),
        _ => None,
    }
}

/// Those of `kept` whose command is `named`, or has it for a word.
fn by_words<'a>(kept: &[&'a KeptProcess], named: &str) -> Vec<&'a KeptProcess> {
    let named = named.trim();
    kept.iter()
        .filter(|one| {
            !named.is_empty()
                && (one.command == named || one.command.split_whitespace().any(|w| w == named))
        })
        .copied()
        .collect()
}

/// The one of `runs` that `named` names: by its identity, by a word of it that no other has, or by
/// nothing where it is the only one.
fn one_of(runs: &[&KeptProcess], named: &str, name: &str) -> Result<ProcessId, String> {
    let several = |some: &[&KeptProcess]| {
        let labels: Vec<String> = some.iter().map(|one| label(one)).collect();
        Err(format!(
            "say which, by the end of its name: {}; `{name}` lists them",
            labels.join(", ")
        ))
    };
    // Two that the same digits end are two to choose from, and not none.
    let ended: Vec<&KeptProcess> = runs
        .iter()
        .filter(|one| by_identity(std::slice::from_ref(**one), named).is_some())
        .copied()
        .collect();
    match ended.as_slice() {
        [] => {}
        [one] => return Ok(one.process_id),
        some => return several(some),
    }
    match (named.trim(), runs) {
        (_, []) => Err("nothing your agents started runs in the background".to_owned()),
        ("", [only]) => Ok(only.process_id),
        ("", several_run) => several(several_run),
        (named, _) => match by_words(runs, named).as_slice() {
            [only] => Ok(only.process_id),
            [] => Err(format!(
                "{:?} names nothing your agents keep running: `{name}` lists them",
                reveal(named)
            )),
            some => several(some),
        },
    }
}

/// What follows the first word of `text`, as it was written, but for the one space that parts them.
fn after_a_word(text: &str) -> &str {
    let text = text.trim_start();
    text.split_once(char::is_whitespace)
        .map_or("", |(_, rest)| rest)
}

/// The first word of `text`, and the rest.
fn first_word(text: &str) -> (&str, &str) {
    let text = text.trim();
    text.split_once(char::is_whitespace)
        .map_or((text, ""), |(first, rest)| (first, rest.trim()))
}

/// How a client's person goes on from a list, `name` being its command.
#[must_use]
pub fn how(name: &str) -> String {
    format!(
        "`{name} <which>` shows what one prints; stop, interrupt, reload, type and close come \
         before which"
    )
}

/// How one ended, in words: `exited 1`, `you stopped it`.
#[must_use]
pub fn end_words(end: &KeptEnd) -> String {
    let how = match (end.state, end.exit_code) {
        (KeptEndState::Exited, Some(code)) => format!("exited {code}"),
        (KeptEndState::Exited, None) => "exited".to_owned(),
        (KeptEndState::Failed, _) => "failed".to_owned(),
        (KeptEndState::Cancelled, _) => "was ended".to_owned(),
        (KeptEndState::Lost, _) => "was lost with its host".to_owned(),
    };
    if end.by_person {
        format!("you stopped it ({how})")
    } else {
        how
    }
}

/// How long ago `at` was at `now`: `12 s`, `5 min`, `3 h`, `2 days`.
fn for_as_long(at: Timestamp, now: Timestamp) -> String {
    let seconds = now.saturating_duration_since(at).as_secs();
    match seconds {
        0..120 => format!("{seconds} s"),
        120..7_200 => format!("{} min", seconds / 60),
        7_200..172_800 => format!("{} h", seconds / 3_600),
        _ => format!("{} days", seconds / 86_400),
    }
}

/// Each of `kept` as a list shows it at `now`, two lines at the most, and then `how` its person goes
/// on, where there is anything to go on with.
#[must_use]
pub fn listed(kept: &[KeptProcess], now: Timestamp, how: &str) -> Vec<String> {
    /// The last line's share of a list. **Provisional.**
    const LAST_LINE: usize = 160;
    if kept.is_empty() {
        return vec!["(your agents keep nothing running in the background)".to_owned()];
    }
    let mut lines = Vec::new();
    for one in kept {
        let whose = one
            .worker
            .as_deref()
            .map(|worker| format!(", a worker's: {}", reveal(worker)))
            .unwrap_or_default();
        lines.push(match &one.ended {
            None => format!(
                "{}  runs for {}{whose}",
                label(one),
                for_as_long(one.started_at, now)
            ),
            Some(end) => format!(
                "{}  {}{}{whose}",
                label(one),
                end_words(end),
                end.at
                    .map(|at| format!(" {} ago", for_as_long(at, now)))
                    .unwrap_or_default()
            ),
        });
        let last: String = reveal(one.last_line.trim())
            .chars()
            .take(LAST_LINE)
            .collect();
        if !last.is_empty() {
            lines.push(format!("    {last}"));
        }
    }
    lines.push(format!("({how})"));
    lines
}

/// What was printed, given a piece at a time, as a person is shown it: whole lines, each as a
/// terminal is left with it where it was written over, with no character that would do something to
/// the screen; the last, unfinished one, as it is so far.
#[derive(Debug, Clone, Default)]
pub struct Printed {
    unfinished: String,
}

impl Printed {
    /// The lines that `text`, the next piece, finishes.
    pub fn more(&mut self, text: &str) -> Vec<String> {
        self.unfinished.push_str(text);
        let Some(end) = self.unfinished.rfind('\n') else {
            // One that is written over without end is no longer than what is left of it.
            if let Some(over) = self.unfinished.trim_end_matches('\r').rfind('\r') {
                self.unfinished.drain(..=over);
            }
            self.bound();
            return Vec::new();
        };
        let rest = self.unfinished.split_off(end + 1);
        let whole = std::mem::replace(&mut self.unfinished, rest);
        self.bound();
        whole.lines().map(drawn).collect()
    }

    /// Keep the latest of a line that does not end.
    fn bound(&mut self) {
        let over = self.unfinished.len().saturating_sub(MOST_UNFINISHED);
        if over > 0 {
            let cut = (over..=self.unfinished.len())
                .find(|at| self.unfinished.is_char_boundary(*at))
                .unwrap_or(self.unfinished.len());
            self.unfinished.drain(..cut);
        }
    }

    /// The line not finished yet, where there is any of it.
    #[must_use]
    pub fn unfinished(&self) -> Option<String> {
        let line = drawn(&self.unfinished);
        (!line.is_empty()).then_some(line)
    }
}

/// `line` as a terminal is left with it, its colours and its moves taken out.
fn drawn(line: &str) -> String {
    let last = line
        .trim_end_matches('\r')
        .rsplit('\r')
        .next()
        .unwrap_or_default();
    let mut out = String::with_capacity(last.len());
    let mut chars = last.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        // A sequence of a terminal's: `ESC [ … letter`, or `ESC ] … BEL`.
        match chars.peek() {
            Some('[') => {
                chars.next();
                while chars
                    .next()
                    .is_some_and(|c| !('\u{40}'..='\u{7e}').contains(&c))
                {}
            }
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\u{7}' || (c == '\u{1b}' && chars.next_if_eq(&'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {
                chars.next();
            }
        }
    }
    reveal_keeping_lines(&out.replace('\t', "    ")).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(command: &str, ends: Option<KeptEnd>) -> KeptProcess {
        KeptProcess {
            process_id: ProcessId::generate(),
            agent_id: AgentId::generate(),
            worker: None,
            program_task_id: None,
            command: command.to_owned(),
            started_at: Timestamp::UNIX_EPOCH,
            last_line: String::new(),
            ended: ends,
        }
    }

    const ENDED: KeptEnd = KeptEnd {
        state: KeptEndState::Exited,
        exit_code: Some(1),
        at: None,
        by_person: false,
    };

    // One is named by the end of its identity, by a word no other that runs has, or by nothing
    // where one alone runs; and one that has ended only to be looked at.
    #[test]
    fn a_program_is_named_by_its_end_by_a_word_or_by_being_the_only_one() {
        let all = [
            kept("npm run dev", None),
            kept("npm run watch", None),
            kept("cargo watch -x test", Some(ENDED)),
        ];
        let ids: Vec<ProcessId> = all.iter().map(|one| one.process_id).collect();
        let asked = |rest: &str| of_processes(&all, rest, ":processes");
        assert_eq!(asked(""), Ok(OfProcesses::List));
        assert_eq!(asked("dev"), Ok(OfProcesses::Show(ids[0])));
        assert_eq!(asked("npm run watch"), Ok(OfProcesses::Show(ids[1])));
        assert_eq!(asked("cargo"), Ok(OfProcesses::Show(ids[2])));
        let digits = short_form(&ids[1]);
        for named in [digits.clone(), format!("…{digits}"), ids[1].to_string()] {
            assert_eq!(
                asked(&format!("stop {named}")),
                Ok(OfProcesses::Act(ids[1], ProcessAct::Stop))
            );
        }
        assert_eq!(
            asked("stop dev now"),
            Ok(OfProcesses::Act(ids[0], ProcessAct::StopNow))
        );
        assert_eq!(
            asked("reload dev"),
            Ok(OfProcesses::Act(ids[0], ProcessAct::Reload))
        );
        for refused in [
            "stop",
            "npm",
            "interrupt npm",
            "stop cargo",
            "reload dev now",
            "nope",
        ] {
            assert!(asked(refused).is_err(), "{refused}");
        }
        let one = &all[..1];
        assert_eq!(
            of_processes(one, "stop now", "/processes"),
            Ok(OfProcesses::Act(ids[0], ProcessAct::StopNow))
        );
        assert_eq!(
            of_processes(one, "close", "/processes"),
            Ok(OfProcesses::Close(ids[0]))
        );
        assert!(of_processes(&[], "stop", "/processes").is_err());
    }

    // What is typed is sent as it is, a word that names a program among it, unless the end of an
    // identity comes first; and a secret is never taken from the line it was written on.
    #[test]
    fn what_is_typed_loses_no_word_to_a_name() {
        let one = [kept("npm run dev", None)];
        let id = one[0].process_id;
        let typed = |rest: &str| of_processes(&one, &format!("type {rest}"), ":processes");
        let sent = |words: &str, line| Ok(OfProcesses::Type(id, words.to_owned(), line));
        assert_eq!(typed("run tests"), sent("run tests", true));
        assert_eq!(typed("npm"), sent("npm", true));
        assert_eq!(typed(&format!("{} y", short_form(&id))), sent("y", true));
        assert_eq!(typed("--no-line q"), sent("q", false));
        assert_eq!(typed("-- --hidden"), sent("--hidden", true));
        // The spaces before a word are a program's to read, as a line of Python's are.
        assert_eq!(typed("    print(x)"), sent("    print(x)", true));
        assert_eq!(
            typed(&format!("{}   indented", short_form(&id))),
            sent("  indented", true)
        );
        assert_eq!(typed("--   --hidden"), sent("  --hidden", true));
        assert_eq!(typed("--hidden"), Ok(OfProcesses::TypeHidden(id)));
        assert!(typed("--hidden hunter22").is_err());
        assert!(typed("").is_err());
        let two = [one[0].clone(), kept("make watch", None)];
        assert!(of_processes(&two, "type dev y", ":processes").is_err());
        let said = format!("{:?}", typed("hunter22"));
        assert!(!said.contains("hunter22"), "{said}");
    }

    // Two that the same digits end are asked about, never the first of them taken.
    #[test]
    fn digits_that_fit_two_name_neither() {
        let with = |digits: &str, command: &str| KeptProcess {
            process_id: format!("process_018f2c1e-0000-7000-8000-0000{digits}")
                .parse()
                .unwrap(),
            ..kept(command, None)
        };
        let all = [with("1111ab12", "one"), with("2222ab12", "two")];
        let asked = |rest: &str| of_processes(&all, rest, ":processes");
        let why = asked("stop ab12").unwrap_err();
        assert!(why.contains("say which") && why.contains("two"), "{why}");
        assert!(asked("ab12").is_err());
        assert_eq!(
            asked("stop 2222ab12"),
            Ok(OfProcesses::Act(all[1].process_id, ProcessAct::Stop))
        );
    }

    // A line that does not end is kept to its latest part.
    #[test]
    fn a_line_without_end_is_bounded() {
        let mut printed = Printed::default();
        for _ in 0..40 {
            assert!(printed.more(&"\u{e9}".repeat(1_000)).is_empty());
        }
        let so_far = printed.unfinished().unwrap();
        assert!(so_far.len() <= MOST_UNFINISHED, "{}", so_far.len());
        assert_eq!(printed.more("!\n")[0].chars().last(), Some('!'));
    }

    // A line written over is shown as it was left, colours and moves are taken out, and a line is
    // shown once it is whole, however it came in pieces.
    #[test]
    fn what_is_printed_is_shown_in_whole_lines_as_a_terminal_is_left_with_them() {
        let mut printed = Printed::default();
        assert!(printed.more("\u{1b}[32mrea").is_empty());
        assert_eq!(printed.unfinished().as_deref(), Some("rea"));
        assert_eq!(
            printed.more("dy\u{1b}[0m\r\n10%\r50%\r100%\nhalf\r"),
            ["ready", "100%"]
        );
        assert_eq!(printed.unfinished().as_deref(), Some("half"));
        assert!(printed.more("whole").is_empty());
        assert_eq!(printed.unfinished().as_deref(), Some("whole"));
        assert_eq!(
            printed.more("\n\u{1b}]0;a title\u{7}a\tb\u{8}\n"),
            ["whole", "a    b\\u{8}"]
        );
    }

    #[test]
    fn a_list_says_what_runs_whose_it_is_and_how_each_ended() {
        let now = Timestamp::UNIX_EPOCH.saturating_add(std::time::Duration::from_secs(300));
        let mut all = [
            kept("npm run dev", None),
            kept(
                "make watch",
                Some(KeptEnd {
                    by_person: true,
                    at: Some(now),
                    ..ENDED
                }),
            ),
        ];
        all[0].last_line = "ready on :3000".to_owned();
        all[0].worker = Some("build the page".to_owned());
        let said = listed(&all, now, &how(":processes")).join("\n");
        for words in [
            "npm run dev …",
            "runs for 5 min, a worker's: build the page",
            "    ready on :3000",
            "you stopped it (exited 1) 0 s ago",
            "`:processes <which>`",
        ] {
            assert!(said.contains(words), "{words}: {said}");
        }
        assert_eq!(listed(&[], now, "").len(), 1);
    }
}

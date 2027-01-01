//! A session's state in words, whoever asks for it: one place for them, so that the shell, the full-screen client
//! and an editor say the same of it.

use oath_core::text::reveal;

use crate::command::ContextInspectResult;
use crate::dto::{RouteTarget, SessionSnapshot, UsageSummary};
use crate::program_words::Typed;

/// What `value` is written as, where that is a word.
fn word(value: &impl serde::Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => word,
        _ => "?".to_owned(),
    }
}

/// The session's tokens, cost and calls so far.
#[must_use]
pub fn usage(usage: &UsageSummary) -> Vec<String> {
    if usage.invocations == 0 {
        return vec!["no model call yet".to_owned()];
    }
    let cache = match (usage.cached_input_tokens, usage.cache_write_tokens) {
        (0, 0) => String::new(),
        (read, 0) => format!(", {read} of them read from the provider's cache"),
        (0, written) => format!(", {written} of them written to the provider's cache"),
        (read, written) => {
            format!(", {read} of them read from the provider's cache and {written} written to it")
        }
    };
    let lines = vec![
        format!("calls      {}", usage.invocations),
        format!("input      {} tokens{cache}", usage.sent_tokens()),
        match usage.thinking_tokens {
            0 => format!("output     {} tokens", usage.output_tokens),
            thought => format!(
                "output     {} tokens, {thought} of them thinking",
                usage.output_tokens
            ),
        },
        format!("reasoning  {} tokens", usage.reasoning_tokens),
        match usage.cost_micros {
            Some(micros) => format!("cost       {micros} micro-units"),
            None => "cost       not priced".to_owned(),
        },
        match usage.cut_short {
            0 => String::new(),
            calls => format!(
                "           and perhaps more: {calls} call(s) were cut short, and may have been billed \
                 beyond what they told"
            ),
        },
        if usage.provider_reported {
            "as the provider reported them".to_owned()
        } else {
            "some of them the host's estimate".to_owned()
        },
    ];
    lines.into_iter().filter(|line| !line.is_empty()).collect()
}

/// The latest context budget, as `oath context budget` prints it.
#[must_use]
pub fn budget(result: &ContextInspectResult) -> Vec<String> {
    let budget = &result.budget;
    let mut lines = vec![
        format!("manifest  {}", result.manifest_id),
        format!("limit     {}", budget.context_limit),
        format!("input     {}", budget.input_budget),
        format!("reserve   {}", budget.output_reserve),
        match budget.optional_budget {
            Some(cap) => format!("optional  {cap}"),
            None => "optional  not recorded".to_owned(),
        },
        format!("spent     {}", budget.spent),
    ];
    if let Some(fill) = budget
        .spent
        .saturating_mul(100)
        .checked_div(budget.context_limit)
    {
        lines.push(format!("fill      {fill}% of the window"));
    }
    lines
}

/// What the turn at work in the session is doing, as far as its host says.
#[must_use]
pub const fn turn_is(snapshot: &SessionSnapshot) -> &'static str {
    match snapshot.turn_waits {
        Some(true) => "waiting",
        Some(false) => "running",
        None => "running or waiting",
    }
}

/// The session's state: what it is called, its folder, its task, its route, its pending questions, its
/// processes and its usage, from a fresh snapshot, in the client `typed` is of. `held` is that
/// client's line for a task its daemon held.
#[must_use]
pub fn status(snapshot: &SessionSnapshot, typed: Typed, held: Option<String>) -> Vec<String> {
    let mut lines = vec![
        format!(
            "session   …{} {}",
            oath_core::ids::short_form(&snapshot.session.session_id),
            word(&snapshot.session.status)
        ),
        format!(
            "folder    {}",
            reveal(
                snapshot
                    .session
                    .workspace
                    .as_deref()
                    .unwrap_or("no folder of this host")
            )
        ),
        match &snapshot.current_turn_id {
            Some(turn) => format!("turn      {turn} {}", turn_is(snapshot)),
            None => "turn      none running".to_owned(),
        },
    ];
    if let Some(title) = &snapshot.session.title {
        lines.insert(1, format!("called    {}", reveal(title)));
    }
    if let Some(task) = &snapshot.root_task {
        lines.push(format!(
            "task      {} {}",
            word(&task.status),
            reveal(&task.objective)
        ));
    }
    lines.extend(held.map(|held| format!("held      {held}")));
    match &snapshot.route {
        Some(route) => lines.push(format!(
            "route     {} ({})",
            reveal(&route.model),
            word(&route.provider)
        )),
        None => lines.push("route     none chosen yet".to_owned()),
    }
    if let Some(pin) = &snapshot.route_pin {
        let to = match &pin.target {
            RouteTarget::Model { name } => reveal(name).into_owned(),
            RouteTarget::Provider { provider } => format!("any model of {}", word(provider)),
        };
        lines.push(match typed.unpin {
            "" => format!("pinned    to {to}"),
            unpin => format!("pinned    to {to}; `{unpin}` lets routing choose again"),
        });
    }
    lines.push(format!(
        "reasoning {}",
        reasoning(snapshot.reasoning.as_ref())
    ));
    if let Some(speed) = snapshot.speed {
        lines.push(format!("speed     {}", speed.word()));
    }
    lines.push(format!(
        "waiting   {} approval(s), {} question(s), {} sign-in(s)",
        snapshot.pending_approvals.len(),
        snapshot.pending_questions.len(),
        snapshot.pending_sign_ins.len()
    ));
    lines.push(format!("processes {} running", snapshot.processes.len()));
    lines.extend(
        snapshot
            .program_tasks
            .iter()
            .flat_map(|task| crate::program_words::lines(task, typed)),
    );
    lines.extend(
        usage(&snapshot.usage)
            .into_iter()
            .map(|line| format!("usage     {line}")),
    );
    lines
}

/// The reasoning level a session's turns prefer and where it comes from,
/// in words: `high, this session's` or `medium, the host's default`.
#[must_use]
pub fn reasoning(reasoning: Option<&crate::dto::ReasoningSummary>) -> String {
    use crate::dto::ReasoningSource;
    match reasoning {
        Some(shown) => match shown.source {
            ReasoningSource::Session => format!("{}, this session's", shown.level.word()),
            ReasoningSource::Host => format!("{}, the host's default", shown.level.word()),
        },
        None => "the least each model offers".to_owned(),
    }
}

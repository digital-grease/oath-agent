//! What a person is shown to answer a question, and the session's state on
//! request: each answer's reach before it is chosen, an approval whole, and
//! `:status`, `:usage` and `:context`, in words both clients and `oath approval
//! resolve` print.

use oath_core::text::reveal;
use oath_protocol::dto::{ApprovalAnswer, ApprovalReach, ReachLifetime, SessionSnapshot};

/// The letter an answer is chosen by, in the panel and after `:a`.
#[must_use]
pub const fn answer_letter(answer: ApprovalAnswer) -> char {
    match answer {
        ApprovalAnswer::Denied => 'd',
        ApprovalAnswer::AllowedOnce => 'o',
        ApprovalAnswer::AllowedTask => 't',
        ApprovalAnswer::AllowedSession => 's',
        ApprovalAnswer::AllowedPolicy => 'p',
    }
}

/// The word an answer is written as, as `oath approval resolve` takes it.
#[must_use]
pub const fn answer_word(answer: ApprovalAnswer) -> &'static str {
    match answer {
        ApprovalAnswer::Denied => "deny",
        ApprovalAnswer::AllowedOnce => "once",
        ApprovalAnswer::AllowedTask => "task",
        ApprovalAnswer::AllowedSession => "session",
        ApprovalAnswer::AllowedPolicy => "policy",
    }
}

/// The answer a letter or a word names, `d` or `deny` and the rest.
#[must_use]
pub fn answer_named(written: &str) -> Option<ApprovalAnswer> {
    [
        ApprovalAnswer::Denied,
        ApprovalAnswer::AllowedOnce,
        ApprovalAnswer::AllowedTask,
        ApprovalAnswer::AllowedSession,
        ApprovalAnswer::AllowedPolicy,
    ]
    .into_iter()
    .find(|answer| {
        written.len() == 1 && written.starts_with(answer_letter(*answer))
            || written == answer_word(*answer)
    })
}

/// What one answer reaches, in a person's words: the grant or the standing
/// rule it makes, over what, for how long, every word the host's revealed.
#[must_use]
pub fn reach_words(capability: &str, reach: &ApprovalReach) -> String {
    let what = || {
        format!(
            "{} on {}",
            reveal(capability),
            reveal(reach.resource.as_deref().unwrap_or("its resource"))
        )
    };
    match reach.lasts {
        None => "nothing is allowed".to_owned(),
        Some(ReachLifetime::Call) => format!("this call only: {}", what()),
        Some(ReachLifetime::Task) => format!("{} until this task ends", what()),
        Some(ReachLifetime::Session) => format!("{} until this session ends", what()),
        Some(ReachLifetime::Standing) => format!(
            "a standing rule for you: {}, in every session, until you withdraw it",
            what()
        ),
    }
}

/// Each answer a question offers, a line each: its letter, its word and
/// its reach, deny always first. A question whose reach the host did not give
/// is offered `deny` alone, saying why, since an answer is never chosen before
/// its reach is shown.
#[must_use]
pub fn reach_lines(capability: &str, reach: &[ApprovalReach]) -> Vec<String> {
    if reach.is_empty() {
        return vec![
            "    d  deny".to_owned(),
            "    (the host did not say what the other answers would allow; `oath approval \
             resolve` answers it)"
                .to_owned(),
        ];
    }
    reach
        .iter()
        .map(|reach| {
            format!(
                "    {}  {:<9} {}",
                answer_letter(reach.answer),
                answer_word(reach.answer),
                if reach.lasts.is_none() {
                    String::new()
                } else {
                    reach_words(capability, reach)
                }
            )
            .trim_end()
            .to_owned()
        })
        .collect()
}

/// Whether `answer` may be sent for a question that gave `reach`: one its
/// reach names, or `deny`, which makes nothing (failing closed where the reach
/// was not given).
#[must_use]
pub fn answerable(reach: &[ApprovalReach], answer: ApprovalAnswer) -> bool {
    answer == ApprovalAnswer::Denied || reach.iter().any(|reach| reach.answer == answer)
}

/// One approval whole, as `oath approval show` prints it: the question, whether
/// it still waits, each answer's reach, and everything its call sends, escaped
/// behind the gutter; what an answer leaves out past its bound is counted,
/// never silently cut.
#[must_use]
pub fn approval_whole_lines(
    inspected: &oath_protocol::command::ApprovalInspectResult,
) -> Vec<String> {
    let pending = &inspected.approval;
    let mut lines = vec![format!(
        "approval  {} {} on {}: {}",
        pending.approval_id,
        reveal(&pending.capability),
        reveal(&pending.resource),
        reveal(&pending.reason)
    )];
    if let Some(extension) = &pending.extension {
        let class = match extension.class {
            oath_protocol::dto::ExtensionKind::DeclarativeSkill => "skill",
            oath_protocol::dto::ExtensionKind::ExecutableSkill => "executable skill",
            oath_protocol::dto::ExtensionKind::ExternalIntegration => "integration",
            oath_protocol::dto::ExtensionKind::RuntimePlugin => "plugin",
        };
        lines.push(format!(
            "          asked by {class} {}/{}@{} {}",
            reveal(&extension.publisher),
            reveal(&extension.name),
            reveal(&extension.version),
            extension.digest
        ));
    }
    if let Some(taint) = &pending.taint {
        lines.push(format!(
            "          tainted: {}; answer once, task or deny",
            super::describe_taint(taint)
        ));
    }
    if inspected.pending {
        lines.push("  answers:".to_owned());
        lines.extend(reach_lines(&pending.capability, &pending.reach));
    } else {
        lines.push("          answered or ended: it no longer waits".to_owned());
    }
    match &inspected.sends {
        None => lines.push("  sends nothing: it stalls no call".to_owned()),
        Some(sends) => {
            lines.push("  sends:".to_owned());
            lines.extend(super::sends_whole(&sends.text));
            if sends.omitted > 0 {
                lines.push(format!(
                    "  … {} more byte(s) of {} not shown{}",
                    sends.omitted,
                    sends.size,
                    sends
                        .artifact_id
                        .map(|artifact| format!(": they are in artifact {artifact}"))
                        .unwrap_or_default()
                ));
            }
        }
    }
    lines
}

/// `:usage`'s lines: the session's tokens, cost and calls so far.
#[must_use]
pub fn usage_lines(usage: &oath_protocol::dto::UsageSummary) -> Vec<String> {
    if usage.invocations == 0 {
        return vec!["no model call yet".to_owned()];
    }
    vec![
        format!("calls      {}", usage.invocations),
        format!("input      {} tokens", usage.input_tokens),
        format!("output     {} tokens", usage.output_tokens),
        format!("reasoning  {} tokens", usage.reasoning_tokens),
        match usage.cost_micros {
            Some(micros) => format!("cost       {micros} micro-units"),
            None => "cost       not priced".to_owned(),
        },
        if usage.provider_reported {
            "as the provider reported them".to_owned()
        } else {
            "some of them the host's estimate".to_owned()
        },
    ]
}

/// `:context`'s lines: the latest context budget, as `oath context budget`
/// prints it.
#[must_use]
pub fn budget_lines(result: &oath_protocol::command::ContextInspectResult) -> Vec<String> {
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

/// `:status`'s lines: the session's state, its route, its pending
/// questions, its processes and its usage, from a fresh snapshot.
#[must_use]
pub fn status_lines(snapshot: &SessionSnapshot) -> Vec<String> {
    let word = |value: &dyn erased::Word| value.word();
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
            Some(turn) => format!("turn      {turn} running or waiting"),
            None => "turn      none running".to_owned(),
        },
    ];
    if let Some(task) = &snapshot.root_task {
        lines.push(format!(
            "task      {} {}",
            word(&task.status),
            reveal(&task.objective)
        ));
    }
    if let Some(held) = &snapshot.session.held {
        lines.push(format!("held      {}", super::held_line(held)));
    }
    match &snapshot.route {
        Some(route) => lines.push(format!(
            "route     {} ({})",
            reveal(&route.model),
            word(&route.provider)
        )),
        None => lines.push("route     none chosen yet".to_owned()),
    }
    if snapshot.route_pin.is_some() {
        lines.push("pinned    yes; `:unpin` lets routing choose again".to_owned());
    }
    lines.push(format!(
        "waiting   {} approval(s), {} question(s), {} sign-in(s)",
        snapshot.pending_approvals.len(),
        snapshot.pending_questions.len(),
        snapshot.pending_sign_ins.len()
    ));
    lines.push(format!("processes {} running", snapshot.processes.len()));
    lines.extend(
        usage_lines(&snapshot.usage)
            .into_iter()
            .map(|line| format!("usage     {line}")),
    );
    lines
}

/// A wire vocabulary's member as the wire spells it.
mod erased {
    pub(super) trait Word {
        fn word(&self) -> String;
    }

    impl<T: serde::Serialize> Word for T {
        fn word(&self) -> String {
            match serde_json::to_value(self) {
                Ok(serde_json::Value::String(word)) => word,
                _ => "?".to_owned(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(answer: ApprovalAnswer, resource: &str) -> ApprovalReach {
        ApprovalReach {
            answer,
            lasts: ReachLifetime::of(answer),
            resource: ReachLifetime::of(answer).map(|_| resource.to_owned()),
        }
    }

    // Each answer's reach is stated before it is chosen, the standing rule's
    // its own scope; a question whose reach the host did not give offers deny
    // alone, and nothing else may be sent for it.
    #[test]
    fn each_answer_is_shown_with_its_reach_and_one_without_is_never_offered() {
        let given = [
            reach(ApprovalAnswer::Denied, ""),
            reach(ApprovalAnswer::AllowedOnce, "workspace w1"),
            reach(ApprovalAnswer::AllowedTask, "workspace w1"),
            reach(ApprovalAnswer::AllowedSession, "workspace w1"),
            reach(ApprovalAnswer::AllowedPolicy, "workspace root"),
        ];
        let lines = reach_lines("process.exec", &given);
        assert_eq!(
            lines,
            [
                "    d  deny",
                "    o  once      this call only: process.exec on workspace w1",
                "    t  task      process.exec on workspace w1 until this task ends",
                "    s  session   process.exec on workspace w1 until this session ends",
                "    p  policy    a standing rule for you: process.exec on workspace root, in \
                 every session, until you withdraw it",
            ]
        );
        for answer in given.iter().map(|r| r.answer) {
            assert!(answerable(&given, answer));
        }
        let none: [ApprovalReach; 0] = [];
        assert!(answerable(&none, ApprovalAnswer::Denied));
        for answer in [
            ApprovalAnswer::AllowedOnce,
            ApprovalAnswer::AllowedTask,
            ApprovalAnswer::AllowedSession,
            ApprovalAnswer::AllowedPolicy,
        ] {
            assert!(!answerable(&none, answer), "{answer:?}");
            assert!(!answerable(&given[..2], ApprovalAnswer::AllowedPolicy));
        }
        assert!(reach_lines("process.exec", &none)[0].ends_with("d  deny"));
        assert!(reach_lines("process.exec", &none).len() == 2);
        // A host's words reach the terminal as their escapes.
        let hidden = reach(ApprovalAnswer::AllowedOnce, "workspace \u{1b}[2Jw");
        assert!(!reach_words("process.exec", &hidden).contains('\u{1b}'));
        for (written, answer) in [
            ("d", ApprovalAnswer::Denied),
            ("deny", ApprovalAnswer::Denied),
            ("o", ApprovalAnswer::AllowedOnce),
            ("task", ApprovalAnswer::AllowedTask),
            ("s", ApprovalAnswer::AllowedSession),
            ("policy", ApprovalAnswer::AllowedPolicy),
        ] {
            assert_eq!(answer_named(written), Some(answer), "{written}");
        }
        for written in ["", "x", "yes", "po", "Deny"] {
            assert_eq!(answer_named(written), None, "{written}");
        }
    }
}

//! What a person is shown to answer a question, and the session's state on
//! request: each answer's reach before it is chosen, an approval whole, and
//! `:status`, `:usage` and `:context`, in words both clients and `oath approval
//! resolve` print; and the models `:pin` lists with none named.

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
    lines.extend(change_lines(inspected.change.as_ref()));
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

/// What a question's call would change of a file, `change`, as its person reads it before they answer:
/// what becomes of the file, then the difference, escaped behind the gutter. Nothing for a call that
/// changes none.
#[must_use]
pub fn change_lines(change: Option<&oath_protocol::command::ApprovalChange>) -> Vec<String> {
    let Some(change) = change else {
        return Vec::new();
    };
    let mut lines: Vec<String> = (oath_protocol::change_words::said(change).iter())
        .map(|said| format!("  {said}"))
        .collect();
    if !change.diff.is_empty() {
        lines.push("  the difference:".to_owned());
        lines.extend(super::sends_whole(&change.diff));
    }
    if change.omitted > 0 {
        lines.push(format!(
            "  … {} more byte(s) of it not shown",
            change.omitted
        ));
    }
    lines
}

/// `:usage`'s lines: the session's tokens, cost and calls so far.
#[must_use]
pub fn usage_lines(usage: &oath_protocol::dto::UsageSummary) -> Vec<String> {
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
        "reasoning {}",
        reasoning_words(snapshot.reasoning.as_ref())
    ));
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
            .flat_map(|task| oath_protocol::program_words::lines(task, super::TYPED)),
    );
    lines.extend(
        usage_lines(&snapshot.usage)
            .into_iter()
            .map(|line| format!("usage     {line}")),
    );
    lines
}

/// What `:pin` prints with no model named: each model the host lists as
/// one a pin can route to (`model.list`), one a line, its name beside its
/// The reasoning level a session's turns prefer and where it comes from,
/// in words: `high, this session's` or `medium, the host's default`.
#[must_use]
pub fn reasoning_words(reasoning: Option<&oath_protocol::dto::ReasoningSummary>) -> String {
    use oath_protocol::dto::ReasoningSource;
    match reasoning {
        Some(shown) => match shown.source {
            ReasoningSource::Session => format!("{}, this session's", shown.level.word()),
            ReasoningSource::Host => format!("{}, the host's default", shown.level.word()),
        },
        None => "the least each model offers".to_owned(),
    }
}

/// `:reasoning`'s lines with no level named: the level the session's turns
/// prefer, where it comes from, and how to change it.
#[must_use]
pub fn reasoning_lines(reasoning: Option<&oath_protocol::dto::ReasoningSummary>) -> Vec<String> {
    vec![
        format!("Reasoning: {}.", reasoning_words(reasoning)),
        "A model without the level is asked for the nearest one it offers.".to_owned(),
        "`:reasoning <off|minimal|low|medium|high|xhigh|max>` sets it for this session; \
         `:reasoning default` returns it to the host's"
            .to_owned(),
    ]
}

/// `:speed`'s lines with no speed named.
#[must_use]
pub fn speed_lines(speed: Option<oath_protocol::dto::CallSpeed>) -> Vec<String> {
    vec![
        format!("speed: {}", speed_words(speed)),
        "`:speed <standard|fast|ultrafast>` sets it for this session, a faster one at more: about \
         twice the price, and up to six times it for ultrafast; `:speed default` returns it to \
         each deployment's own"
            .to_owned(),
    ]
}

fn speed_words(speed: Option<oath_protocol::dto::CallSpeed>) -> &'static str {
    speed.map_or("each deployment's own", oath_protocol::dto::CallSpeed::word)
}

/// What came of `:speed <speed>`.
#[must_use]
pub fn speed_set_lines(result: &oath_protocol::command::SessionSetSpeedResult) -> Vec<String> {
    let words = speed_words(result.speed);
    vec![if result.changed {
        format!("(speed: {words}, from the next model call)")
    } else {
        format!("(the speed was already {words})")
    }]
}

/// What came of `:reasoning <level>`: the level the session's turns now
/// prefer, from their next model call.
#[must_use]
pub fn reasoning_set_lines(
    result: &oath_protocol::command::SessionSetReasoningResult,
) -> Vec<String> {
    let words = reasoning_words(result.reasoning.as_ref());
    vec![if result.changed {
        format!("(reasoning: {words}, from the next model call)")
    } else {
        format!("(reasoning was already {words})")
    }]
}

/// family and version, the one the session is pinned to now marked;
/// a pin to a model the host does not list, or to a provider, said
/// beneath; and how to pin one. `pinned` is the snapshot's pin, `None`
/// where the session has none or the client could not read it. Every
/// What `:pin` alone offers in the full-screen client: each model the host
/// lists, its family and version beside, the one the session is pinned to
/// marked; and, where it is pinned, letting routing choose again.
#[must_use]
pub fn model_choices(
    models: &[oath_protocol::command::ModelEntry],
    pinned: Option<&oath_protocol::dto::RouteTarget>,
) -> crate::render::Choices {
    use oath_protocol::dto::RouteTarget;
    let mut items: Vec<crate::render::Choice> = models
        .iter()
        .map(|model| crate::render::Choice {
            label: reveal(&model.name).into_owned(),
            detail: format!("{} {}", reveal(&model.family), reveal(&model.version)),
            line: format!(":pin {}", model.name),
            current: matches!(pinned, Some(RouteTarget::Model { name }) if *name == model.name),
        })
        .collect();
    if !items.is_empty() && pinned.is_some() {
        items.push(crate::render::Choice {
            label: "unpin".to_owned(),
            detail: "let routing choose again".to_owned(),
            line: ":unpin".to_owned(),
            current: false,
        });
    }
    crate::render::Choices {
        title: "models".to_owned(),
        items,
    }
}

/// character no person can see is written as its escape.
#[must_use]
pub fn model_lines(
    models: &[oath_protocol::command::ModelEntry],
    pinned: Option<&oath_protocol::dto::RouteTarget>,
) -> Vec<String> {
    use oath_protocol::dto::RouteTarget;
    let pinned_model = match pinned {
        Some(RouteTarget::Model { name }) => Some(name.as_str()),
        Some(RouteTarget::Provider { .. }) | None => None,
    };
    let mut lines = Vec::new();
    if models.is_empty() {
        lines.push(
            "(the host lists no model a session can be pinned to: `models.toml` declares the \
             models it routes to)"
                .to_owned(),
        );
    } else {
        lines.push("Models a session can be pinned to:".to_owned());
        let names: Vec<String> = models
            .iter()
            .map(|model| reveal(&model.name).into_owned())
            .collect();
        let width = names
            .iter()
            .map(|name| name.chars().count())
            .max()
            .unwrap_or(0);
        for (model, name) in models.iter().zip(&names) {
            let now = pinned_model == Some(model.name.as_str());
            lines.push(format!(
                "{}{name:<width$}  {} {}{}",
                if now { "* " } else { "  " },
                reveal(&model.family),
                reveal(&model.version),
                if now { ", pinned now" } else { "" },
            ));
        }
    }
    match pinned {
        Some(RouteTarget::Model { name }) if !models.iter().any(|model| &model.name == name) => {
            lines.push(format!(
                "(pinned now to {}, which the host does not route to normally)",
                reveal(name)
            ));
        }
        Some(RouteTarget::Provider { provider }) => lines.push(format!(
            "(pinned now to the provider {})",
            oath_core::inference::ProviderKind::from(*provider).config_name()
        )),
        Some(RouteTarget::Model { .. }) | None => {}
    }
    if !models.is_empty() {
        lines.push(
            "`:pin <name>` holds this session to it; `:unpin` lets routing choose again".to_owned(),
        );
    } else if pinned.is_some() {
        lines.push("`:unpin` lets routing choose again".to_owned());
    }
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

    // What a call would do to a file is shown before its answer is given: what becomes of the file, the
    // difference, and how much of it is not here, with nothing in either that no person can see.
    #[test]
    fn what_a_call_would_change_is_shown_with_what_becomes_of_the_file() {
        use oath_protocol::command::ApprovalChange;
        assert!(change_lines(None).is_empty());
        let change = ApprovalChange {
            path: "a\u{202e}b.txt".to_owned(),
            creates: true,
            diff: "@@ -0,0 +1 @@\n+hi\u{1b}[2J\n".to_owned(),
            omitted: 3,
            ..ApprovalChange::default()
        };
        let lines = change_lines(Some(&change));
        assert_eq!(
            lines[0],
            "  It makes a\\u{202E}b.txt, which is not there yet."
        );
        assert!(
            lines.iter().any(|line| line.contains("+hi\\u{1B}[2J")),
            "{lines:?}"
        );
        assert_eq!(lines.last().unwrap(), "  … 3 more byte(s) of it not shown");
        let moved = ApprovalChange {
            path: "a.txt".to_owned(),
            moved_to: Some("c.txt".to_owned()),
            ..ApprovalChange::default()
        };
        assert_eq!(change_lines(Some(&moved)), ["  It moves a.txt to c.txt."]);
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

    // A pin the listing cannot mark, to a model the host does not route to
    // normally or to a provider, is said beneath it, with how to undo it where
    // nothing is listed; and a host's words reach the terminal as their
    // escapes.
    #[test]
    fn a_pin_the_model_listing_cannot_mark_is_said_beneath_it() {
        use oath_protocol::dto::{RouteProvider, RouteTarget};
        let box_model = oath_protocol::command::ModelEntry {
            name: "box".to_owned(),
            family: "llama\u{1b}[2J".to_owned(),
            version: "3.1".to_owned(),
        };
        let kept = RouteTarget::Model {
            name: "old-box".to_owned(),
        };
        let lines = model_lines(std::slice::from_ref(&box_model), Some(&kept));
        assert_eq!(
            lines,
            [
                "Models a session can be pinned to:",
                "  box  llama\\u{1B}[2J 3.1",
                "(pinned now to old-box, which the host does not route to normally)",
                "`:pin <name>` holds this session to it; `:unpin` lets routing choose again",
            ]
        );
        let provider = RouteTarget::Provider {
            provider: RouteProvider::Anthropic,
        };
        let lines = model_lines(&[], Some(&provider));
        assert_eq!(
            lines[1..],
            [
                "(pinned now to the provider anthropic)",
                "`:unpin` lets routing choose again"
            ],
            "{lines:?}"
        );
        assert_eq!(model_lines(&[], None).len(), 1);
    }

    // `:usage` says every input token sent, as a turn's line does, and how much
    // of it a provider's cache read or wrote; a session with no cache figure
    // says none.
    #[test]
    fn usage_says_every_input_token_sent_and_what_a_cache_read_and_wrote() {
        let mut usage = oath_protocol::dto::UsageSummary {
            input_tokens: 127,
            output_tokens: 6,
            invocations: 2,
            provider_reported: true,
            ..oath_protocol::dto::UsageSummary::default()
        };
        assert_eq!(usage_lines(&usage)[1], "input      127 tokens");
        usage.cache_write_tokens = 9_800;
        assert_eq!(
            usage_lines(&usage)[1],
            "input      9927 tokens, 9800 of them written to the provider's cache"
        );
        usage.cached_input_tokens = 9_800;
        assert_eq!(
            usage_lines(&usage)[1],
            "input      19727 tokens, 9800 of them read from the provider's cache and 9800 \
             written to it"
        );
        usage.cache_write_tokens = 0;
        assert_eq!(
            usage_lines(&usage)[1],
            "input      9927 tokens, 9800 of them read from the provider's cache"
        );
    }
}

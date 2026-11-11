//! `oath policy rules`, `oath policy withdraw` and `oath grant list`: a
//! person's standing answers and live grants, each with where it came
//! from, and a standing answer withdrawn.
//!
//! Each is sent through a serving daemon, or answered in process through the
//! one function the daemon answers with
//! (`oath_daemon::answer_authority_request`), as `oath grant revoke` is. A
//! listing line names each by its short id, which `oath policy withdraw` and
//! `oath grant revoke` take, and every word a file or a server chose is shown
//! with each character no person can see written as its escape.

use oath_core::ids::short_form;
use oath_core::text::reveal;
use oath_protocol::command::{GrantListResult, PolicyRuleRevokeResult, PolicyRulesResult};
use oath_protocol::dto::{
    AuthorityOrigin, GrantLasts, GrantSummary, RuleEffect, StandingRuleSummary,
};

/// Print `oath policy rules`' answer: one line per rule, oldest first.
pub(crate) fn print_rules(result: &PolicyRulesResult) {
    if result.rules.is_empty() {
        println!("no standing rule speaks for you");
    }
    for rule in &result.rules {
        println!("{}", rule_line(rule));
    }
    if result.left_out > 0 {
        println!("{} more not listed", result.left_out);
    }
}

/// Print `oath grant list`'s answer: one line per grant, oldest first.
pub(crate) fn print_grants(result: &GrantListResult) {
    if result.grants.is_empty() {
        println!("no live grant is held with your authority");
    }
    for grant in &result.grants {
        println!("{}", grant_line(grant));
    }
    if result.left_out > 0 {
        println!("{} more not listed", result.left_out);
    }
}

/// Print `oath policy withdraw`'s answer.
pub(crate) fn print_withdrawn(result: &PolicyRuleRevokeResult) {
    println!(
        "withdrawn {}; the next call it covered asks again",
        short_form(&result.rule_id)
    );
    for grant in &result.grants_revoked {
        println!("revoked   {}, minted under it", short_form(grant));
    }
}

/// One rule's line: its short id, what it says about what, its layer, where
/// it came from, and whether it is withdrawn.
pub(crate) fn rule_line(rule: &StandingRuleSummary) -> String {
    let effect = match rule.effect {
        RuleEffect::Allow => "allow",
        RuleEffect::Deny => "deny",
        RuleEffect::RequireApproval => "ask",
    };
    let layer = serde_json::to_value(rule.source)
        .ok()
        .and_then(|v| v.as_str().map(str::to_lowercase))
        .unwrap_or_default();
    let mut line = format!(
        "{}  {effect:<5}  {} on {}  {layer}{}  from {}",
        short_form(&rule.rule_id),
        reveal(&rule.subject),
        reveal(&rule.resource),
        if rule.trusted { "" } else { " (untrusted)" },
        origin_words(&rule.origin),
    );
    match rule.withdrawn_at {
        Some(at) => line.push_str(&format!("  withdrawn {}", at.to_rfc3339())),
        None => {
            if let AuthorityOrigin::File { .. } = rule.origin {
                line.push_str("  (edit the file to withdraw it)");
            }
        }
    }
    line
}

/// One grant's line: its short id, what it authorizes over what, how long
/// it lasts, the session it serves and where it came from.
pub(crate) fn grant_line(grant: &GrantSummary) -> String {
    let lasts = match grant.lasts {
        GrantLasts::OneUse => "once",
        GrantLasts::Operation => "one call",
        GrantLasts::Turn => "this turn",
        GrantLasts::Task => "the task",
        GrantLasts::Session => "the session",
        GrantLasts::TimeLease => "a lease",
        GrantLasts::PersistentPolicyDerived => "while its rule allows",
    };
    format!(
        "{}  {} on {}  for {lasts}{}{}  from {}",
        short_form(&grant.grant_id),
        reveal(&grant.capability),
        reveal(&grant.resource),
        grant
            .expires_at
            .map(|at| format!(" until {}", at.to_rfc3339()))
            .unwrap_or_default(),
        grant
            .session_id
            .map(|s| format!("  in session {}", short_form(&s)))
            .unwrap_or_default(),
        origin_words(&grant.origin),
    )
}

/// Where a rule or a grant came from, in a person's words.
fn origin_words(origin: &AuthorityOrigin) -> String {
    match origin {
        AuthorityOrigin::Answer {
            approval_id,
            answer,
            session_id,
            answered_at,
        } => {
            let mut words = format!("your answer to approval {}", short_form(approval_id));
            if let Some(answer) = answer {
                words.push_str(&format!(
                    " ({})",
                    serde_json::to_value(answer)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_lowercase))
                        .unwrap_or_default()
                ));
            }
            if let Some(session) = session_id {
                words.push_str(&format!(" in session {}", short_form(session)));
            }
            if let Some(at) = answered_at {
                words.push_str(&format!(" at {}", at.to_rfc3339()));
            }
            words
        }
        AuthorityOrigin::File { path } => format!("the file {}", reveal(path)),
        AuthorityOrigin::DefaultSet => {
            "the default set: grants.default, --allow, or the built-in tools".to_owned()
        }
        AuthorityOrigin::BuiltIn => "a rule built into the host".to_owned(),
        AuthorityOrigin::Host => "another act of yours, an extension's enabling".to_owned(),
        AuthorityOrigin::Delegated { parent_grant_id } => {
            format!("grant {}, delegated", short_form(parent_grant_id))
        }
    }
}

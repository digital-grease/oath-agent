//! `policy.rules`, `grant.list` and `policy.rule.revoke`: a person's
//! standing answers and live grants as the wire lists them, and a standing
//! rule withdrawn.
//!
//! The listing and the withdrawal are the runtime's
//! ([`oath_runtime::standing`]), one implementation the daemon and the
//! command line in process both answer through
//! ([`crate::server::answer_authority_request`]); this module projects what
//! it found onto the protocol's summaries. A resource in a folder is named
//! by the folder's directory, as a person knows it, every character no
//! person can see written as its escape.

use oath_core::capability::{PolicyMatcher, ResourceMatch, ResourceScope};
use oath_core::ids::{PolicyRuleId, PrincipalId, SessionId};
use oath_protocol::command::{
    GrantListResult, LISTED_AUTHORITY, PolicyRuleRevokeResult, PolicyRulesResult,
};
use oath_protocol::dto::{
    AuthorityOrigin, GrantLasts, GrantSummary, PolicySource, RuleEffect, StandingRuleSummary,
    describe_resource,
};
use oath_runtime::host_commands::HostAuthority;
use oath_runtime::standing::{self, LiveGrant, StandingRule};

use crate::error::DaemonResult;

/// The rules that speak for `by`, withdrawn ones too when `all`, at most
/// [`LISTED_AUTHORITY`], the oldest first.
///
/// # Errors
///
/// The runtime's, when the store cannot be read.
pub fn rules(
    authority: &HostAuthority,
    by: PrincipalId,
    all: bool,
) -> DaemonResult<PolicyRulesResult> {
    let found = authority.standing_rules(by, all)?;
    let (rules, left_out) = bounded(found.iter().map(rule_summary).collect(), 0);
    Ok(PolicyRulesResult { rules, left_out })
}

/// The live grants held with `by`'s authority, `session`'s alone when one
/// is named, at most [`LISTED_AUTHORITY`], the oldest first. A grant whose
/// lifetime this build has no wire value for is counted as left out, never
/// shown as another.
///
/// # Errors
///
/// The runtime's, when the store cannot be read.
pub fn grants(
    authority: &HostAuthority,
    by: PrincipalId,
    session: Option<SessionId>,
) -> DaemonResult<GrantListResult> {
    let found = authority.live_grants(by, session)?;
    let described: Vec<GrantSummary> = found.iter().filter_map(grant_summary).collect();
    let undescribed = found.len() - described.len();
    let (grants, left_out) = bounded(described, undescribed);
    Ok(GrantListResult { grants, left_out })
}

/// The oldest [`LISTED_AUTHORITY`] of `listed`, and how many were left
/// out: those past the bound and `undescribed` more.
fn bounded<T>(mut listed: Vec<T>, undescribed: usize) -> (Vec<T>, u32) {
    let past = listed.len().saturating_sub(LISTED_AUTHORITY);
    listed.truncate(LISTED_AUTHORITY);
    (
        listed,
        u32::try_from(past.saturating_add(undescribed)).unwrap_or(u32::MAX),
    )
}

/// Withdraw `rule_id`, `by`'s standing answer.
///
/// # Errors
///
/// The runtime's refusal: an unknown rule, one already withdrawn, another
/// principal's, one from a file or one the host made for another act.
pub fn withdraw(
    authority: &HostAuthority,
    by: PrincipalId,
    rule_id: PolicyRuleId,
    reason: Option<&str>,
) -> DaemonResult<PolicyRuleRevokeResult> {
    let withdrawn = authority.withdraw_rule(by, rule_id, reason)?;
    Ok(PolicyRuleRevokeResult {
        rule_id: withdrawn.rule_id,
        withdrawn_at: withdrawn.withdrawn_at,
        grants_revoked: withdrawn.grants_revoked,
    })
}

fn rule_summary(standing: &StandingRule) -> StandingRuleSummary {
    let rule = &standing.rule;
    let (subject, resource) = match &rule.matcher {
        PolicyMatcher::Capability {
            capability,
            resource: ResourceMatch::Any,
        } => (capability.to_string(), "anything".to_owned()),
        PolicyMatcher::Capability {
            capability,
            resource: ResourceMatch::Scope { resource_scope },
        } => (
            capability.to_string(),
            described(resource_scope, standing.folder.as_deref()),
        ),
        PolicyMatcher::Setting { setting } => (setting.name().to_owned(), "anything".to_owned()),
    };
    StandingRuleSummary {
        rule_id: rule.id,
        subject,
        resource,
        effect: RuleEffect::from(rule.effect),
        source: PolicySource::from(rule.source),
        trusted: rule.trusted,
        origin: origin(&standing.origin),
        created_at: rule.created_at,
        withdrawn_at: rule.revoked_at,
    }
}

fn grant_summary(live: &LiveGrant) -> Option<GrantSummary> {
    let grant = &live.grant;
    Some(GrantSummary {
        grant_id: grant.id,
        capability: grant.capability.to_string(),
        resource: described(&grant.resource_scope, live.folder.as_deref()),
        lasts: GrantLasts::try_from(grant.lifetime).ok()?,
        session_id: live.session_id,
        origin: origin(&live.origin),
        rule_id: live.rule_id,
        created_at: grant.created_at,
        expires_at: grant.expires_at,
    })
}

/// A resource as a person is shown it: a folder's by its directory, any
/// other as a question shows it.
fn described(scope: &ResourceScope, folder: Option<&str>) -> String {
    match (scope, folder) {
        (ResourceScope::Workspace { .. }, Some(folder)) => {
            format!("folder {}", oath_core::text::reveal(folder))
        }
        (ResourceScope::WorkspacePath { path, .. }, Some(folder)) => format!(
            "{} in folder {}",
            oath_core::text::reveal(path),
            oath_core::text::reveal(folder)
        ),
        _ => describe_resource(scope, None),
    }
}

fn origin(origin: &standing::AuthorityOrigin) -> AuthorityOrigin {
    match origin {
        standing::AuthorityOrigin::Answer {
            approval_id,
            resolution,
            session_id,
            answered_at,
        } => AuthorityOrigin::Answer {
            approval_id: *approval_id,
            answer: resolution.map(oath_protocol::dto::ApprovalAnswer::from),
            session_id: *session_id,
            answered_at: *answered_at,
        },
        standing::AuthorityOrigin::File { path } => AuthorityOrigin::File {
            path: oath_core::text::reveal(path).into_owned(),
        },
        standing::AuthorityOrigin::DefaultSet => AuthorityOrigin::DefaultSet,
        standing::AuthorityOrigin::BuiltIn => AuthorityOrigin::BuiltIn,
        standing::AuthorityOrigin::Host => AuthorityOrigin::Host,
        standing::AuthorityOrigin::Delegated { parent_grant_id } => AuthorityOrigin::Delegated {
            parent_grant_id: *parent_grant_id,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A listing holds at most its bound, the oldest kept, and says how many it
    // left out, a grant it cannot describe among them.
    #[test]
    fn a_listing_keeps_the_oldest_within_its_bound_and_counts_the_rest() {
        let (kept, left_out) = bounded((0..LISTED_AUTHORITY + 3).collect(), 2);
        assert_eq!(kept.len(), LISTED_AUTHORITY);
        assert_eq!(kept.first(), Some(&0));
        assert_eq!(left_out, 5);
        let (all, none) = bounded(vec![1, 2], 0);
        assert_eq!((all, none), (vec![1, 2], 0));
    }
}

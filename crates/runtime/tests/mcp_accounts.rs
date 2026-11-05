//! A remote MCP server's change of account, end to end over the loopback
//! OAuth fake and the host's real HTTPS client: a sign-in as another account
//! than the integration's last, or where the server names none, withdraws every
//! standing answer a person gave for the integration and every active grant
//! scoped to it, in the sign-in's own commit, caused by
//! `integration.account_changed`; one as the same account, a first sign-in and
//! a renewal change nothing; a policy file's rule is the person's own, kept and
//! named; a held call is asked again when it wakes; and no subject reaches an
//! event or the session's record. The fake speaks OpenID Connect where a test
//! asks, its ID tokens signed with a key made for the tests alone; the sessions
//! are kept in a temporary state directory and a keyring held in memory, never
//! the person's.

use std::sync::Arc;

use oath_core::capability::{
    ApprovalResolution, CapabilityGrant, GrantIssuer, GrantStatus, PolicyEffect, PolicyLayer,
    PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch, ResourceScope,
};
use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated, StreamRef};
use oath_core::ids::{ExtensionId, SessionId};
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::Clock as _;
use oath_execution::account::TokenPlace;
use oath_runtime::mcp_sign_in::{McpSignedIn, SignInRequest};
use oath_runtime::{Cancellation, InProcessSessionRuntime, SessionRuntime, TurnOutcome};
use oath_store::StateMutation;
use oath_store::repository::approval;
use serde_json::json;

use crate::mcp_sign_in::{Lab, browse, call, text};

const TOOL: &str = "mcp.tracker.get_issue";

/// A lab whose tracker speaks OpenID Connect, signing in `subject`.
async fn lab_as(subject: &str) -> Lab {
    let lab = Lab::new(&["tracker"]).await;
    lab.fake("tracker").set(|k| {
        k.openid = true;
        k.subject = subject.to_owned();
    });
    lab
}

/// Sign the tracker in, playing the browser: what the sign-in kept and
/// withdrew.
async fn signed_in(lab: &Lab) -> McpSignedIn {
    let fake = Arc::clone(lab.fake("tracker"));
    let open = move |url: &oath_core::secret::Secret| {
        let url = url.expose_to_send().to_owned();
        let fake = Arc::clone(&fake);
        std::thread::spawn(move || browse(&fake, &url));
    };
    lab.host()
        .sign_in_integration(
            "tracker",
            LOCAL_USER,
            &SignInRequest::at(TokenPlace::File),
            &|_| {},
            &open,
        )
        .await
        .unwrap()
}

/// A turn that searches, selects the tracker's tool and calls it.
fn script() -> Vec<serde_json::Value> {
    vec![
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": TOOL})),
        call(TOOL, json!({"id": 7})),
        text("first"),
        call(TOOL, json!({"id": 8})),
        text("second"),
    ]
}

/// Answer every question `session_id` waits on with `resolution`, until
/// its turn stops on something other than a question.
async fn answered(
    lab: &Lab,
    rt: &InProcessSessionRuntime,
    session_id: SessionId,
    mut outcome: TurnOutcome,
    resolution: ApprovalResolution,
) -> TurnOutcome {
    while outcome.outcome == LoopOutcome::Waiting && lab.pending(session_id) {
        for asked in pending(lab, session_id) {
            oath_execution::ApprovalDesk::new(
                Arc::clone(&lab.db),
                Arc::clone(&lab.writer),
                lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
            )
            .resolve(asked.id, resolution, LOCAL_USER)
            .unwrap();
        }
        outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
    }
    outcome
}

fn pending(lab: &Lab, session_id: SessionId) -> Vec<oath_core::capability::ApprovalRequest> {
    approval::list_pending_for_session(&lab.db.reader().unwrap(), session_id).unwrap()
}

/// A session's first prompt, its tracker's call answered with `resolution`.
async fn answered_once(
    lab: &Lab,
    rt: &InProcessSessionRuntime,
    resolution: ApprovalResolution,
) -> SessionId {
    let session_id = rt.create_session("issues").await.unwrap();
    let outcome = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    let outcome = answered(lab, rt, session_id, outcome, resolution).await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    session_id
}

fn scoped_to(scope: &ResourceScope, id: ExtensionId) -> bool {
    matches!(scope, ResourceScope::Integration { integration_id, .. } if *integration_id == id)
}

/// The standing answers in force for the integration `id`.
fn standing(lab: &Lab, id: ExtensionId) -> Vec<PolicyRule> {
    oath_store::repository::policy::list_in_force(&lab.db.reader().unwrap())
        .unwrap()
        .into_iter()
        .filter(|rule| {
            matches!(&rule.matcher, PolicyMatcher::Capability {
                resource: ResourceMatch::Scope { resource_scope }, ..
            } if scoped_to(resource_scope, id))
        })
        .collect()
}

/// The active grants scoped to the integration `id`.
fn scoped(lab: &Lab, id: ExtensionId) -> Vec<CapabilityGrant> {
    oath_store::repository::grant::list_active(&lab.db.reader().unwrap())
        .unwrap()
        .into_iter()
        .filter(|grant| scoped_to(&grant.resource_scope, id))
        .collect()
}

/// The active grants a person gave for the integration `id`: each their
/// answer minted, and each minted under one of their standing answers.
fn active(lab: &Lab, id: ExtensionId) -> Vec<CapabilityGrant> {
    let answers: Vec<_> = oath_store::repository::policy::list_in_force(&lab.db.reader().unwrap())
        .unwrap()
        .into_iter()
        .filter(|rule| rule.approved_by.is_some())
        .map(|rule| rule.id)
        .collect();
    scoped(lab, id)
        .into_iter()
        .filter(|grant| match &grant.issued_by {
            GrantIssuer::Approval { .. } => true,
            GrantIssuer::Policy { rule_id } => answers.contains(rule_id),
            _ => false,
        })
        .collect()
}

/// The host's own grants for the integration's connections, from its
/// configuration: never a person's answer.
fn connections(lab: &Lab, id: ExtensionId) -> Vec<CapabilityGrant> {
    scoped(lab, id)
        .into_iter()
        .filter(|grant| grant.capability.to_string() == "secrets.use")
        .collect()
}

fn account_changes(lab: &Lab) -> Vec<oath_core::event::EventEnvelope> {
    lab.events()
        .into_iter()
        .filter(|e| matches!(e.payload, DomainEvent::IntegrationAccountChanged(_)))
        .collect()
}

/// A standing answer from one session, a session's grant from another and
/// a task's grant from a third, each answering a call of the tracker's.
async fn answered_both_ways(lab: &Lab) -> InProcessSessionRuntime {
    answered_both_ways_for(lab, TOOL).await
}

/// As [`answered_both_ways`], for `tool`.
async fn answered_both_ways_for(lab: &Lab, tool: &str) -> InProcessSessionRuntime {
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": tool})),
        call(tool, json!({"id": 7})),
        text("first"),
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": tool})),
        call(tool, json!({"id": 8})),
        text("second"),
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": tool})),
        call(tool, json!({"id": 9})),
        text("third"),
    ]);
    answered_once(lab, &rt, ApprovalResolution::AllowedSession).await;
    answered_once(lab, &rt, ApprovalResolution::AllowedTask).await;
    answered_once(lab, &rt, ApprovalResolution::AllowedPolicy).await;
    rt
}

/// A new session's call of the tracker's tool, which is asked about: the
/// question's reason.
async fn asked_reason(lab: &Lab) -> String {
    let rt = lab.runtime(&script());
    let session_id = rt.create_session("issues").await.unwrap();
    let outcome = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    let asked = pending(lab, session_id);
    assert_eq!(asked.len(), 1, "{asked:?}");
    rt.shutdown().await;
    asked[0].reason.clone()
}

/// A grant delegated from `parent`, as a child's would be: the same
/// capability and scope, issued by delegation.
fn delegate(lab: &Lab, parent: &CapabilityGrant) -> CapabilityGrant {
    let child = CapabilityGrant {
        id: lab.writer.ids().next(),
        issued_by: GrantIssuer::Delegation {
            parent_grant_id: parent.id,
        },
        parent_grant_id: Some(parent.id),
        ..parent.clone()
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(child.id),
                lab.clock.now(),
                DomainEvent::CapabilityGrantIssued(oath_core::event::CapabilityGrantIssued::from(
                    &child,
                )),
            )
            .principal(LOCAL_USER)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                child.clone(),
            ))],
        )
        .unwrap();
    child
}

// A sign-in naming another subject withdraws, in its own commit, the standing
// answer a person gave for the integration and every active grant scoped to it,
// each revocation caused by `integration.account_changed`, itself caused by the
// sign-in; the next call is asked again, its question saying why; nothing names
// an account.
#[tokio::test(flavor = "multi_thread")]
async fn a_standing_answer_and_a_grant_are_withdrawn_by_a_sign_in_as_another_subject() {
    let lab = lab_as("person-1").await;
    let first = signed_in(&lab).await;
    assert!(first.first && !first.account_changed && first.withdrawn.is_none());
    let account = first.record.account.clone().expect("the server named one");
    let id = lab.extension_id("tracker");
    let rt = answered_both_ways(&lab).await;
    rt.shutdown().await;
    assert_eq!(standing(&lab, id).len(), 1, "the standing answer");
    let mut grants = active(&lab, id);
    let lifetimes: Vec<_> = grants.iter().map(|g| g.lifetime).collect();
    assert!(
        lifetimes.contains(&oath_core::capability::GrantLifetime::Session)
            && lifetimes.contains(&oath_core::capability::GrantLifetime::Task),
        "a session's grant and a task's: {lifetimes:?}"
    );
    let own = connections(&lab, id);
    assert!(!own.is_empty(), "the host's own, for its connections");
    // One delegated from a person's, as a child's is, goes with it.
    grants.push(delegate(&lab, &grants[0]));

    lab.fake("tracker")
        .set(|k| k.subject = "person-2".to_owned());
    let second = signed_in(&lab).await;
    assert!(second.account_changed);
    assert_ne!(second.record.account.as_deref(), Some(account.as_str()));
    let withdrawn = second.withdrawn.clone().expect("what it withdrew");
    assert_eq!(withdrawn.rules, 1);
    assert_eq!(withdrawn.grants as usize, grants.len());
    assert!(withdrawn.kept_files.is_empty());
    assert!(standing(&lab, id).is_empty());
    assert!(active(&lab, id).is_empty());
    // A grant the host minted from the integration's configuration is no
    // person's answer, and stays.
    assert_eq!(connections(&lab, id), own);
    for grant in &grants {
        let stored = oath_store::repository::grant::get(&lab.db.reader().unwrap(), grant.id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, GrantStatus::Revoked);
    }

    // One commit: the sign-in, its account's change caused by it, and each
    // revocation caused by the change, on the integration's stream.
    let events = lab.events();
    let signed: Vec<_> = events
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
        .collect();
    let [changed] = &account_changes(&lab)[..] else {
        panic!("one change of account");
    };
    assert_eq!(changed.causation_id, Some(signed[1].id));
    assert_eq!(changed.stream, StreamRef::extension(id));
    assert_eq!(changed.principal_id, Some(LOCAL_USER));
    let DomainEvent::IntegrationAccountChanged(payload) = &changed.payload else {
        unreachable!()
    };
    assert_eq!(payload.rules_revoked, 1);
    assert_eq!(payload.grants_revoked as usize, grants.len());
    let caused: Vec<_> = events
        .iter()
        .filter(|e| e.causation_id == Some(changed.id))
        .collect();
    assert_eq!(caused.len(), 1 + grants.len());
    assert!(caused.iter().all(|e| matches!(
        e.payload,
        DomainEvent::PolicyRuleRevoked(_) | DomainEvent::CapabilityGrantRevoked(_)
    )));
    assert!(caused.iter().all(|e| e.global_seq > signed[1].global_seq));

    // The next call is asked again, its question saying why.
    let rt = lab.runtime(&script());
    let session_id = rt.create_session("issues").await.unwrap();
    let outcome = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    let asked = pending(&lab, session_id);
    assert_eq!(asked.len(), 1, "{asked:?}");
    let counted = format!(
        "{} standing answer(s) and {} grant(s)",
        withdrawn.rules, withdrawn.grants
    );
    assert!(
        asked[0].reason.contains("another account") && asked[0].reason.contains(&counted),
        "{}",
        asked[0].reason
    );
    rt.shutdown().await;

    // Signed in again as the same account: nothing withdrawn, and a later
    // question says nothing of the change before it.
    let again = signed_in(&lab).await;
    assert!(!again.account_changed);
    assert!(
        !asked_reason(&lab).await.contains("another account"),
        "only the last sign-in's change is told"
    );

    // No subject in any event, nor in what the host keeps of the session.
    for envelope in &events {
        let text = serde_json::to_string(&envelope.payload).unwrap();
        assert!(
            !text.contains("person-1") && !text.contains("person-2"),
            "{text}"
        );
    }
    for (path, text) in lab.every_file() {
        assert!(
            !text.contains("person-1") && !text.contains("person-2"),
            "{}",
            path.display()
        );
    }
}

// A sign-in naming the same subject, a first sign-in and a renewal change
// nothing: the standing answer and the grant stay, no change of account is
// recorded, and the kept account is as it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_as_the_same_subject_and_a_renewal_withdraw_nothing() {
    let lab = lab_as("person-1").await;
    let first = signed_in(&lab).await;
    let id = lab.extension_id("tracker");
    let rt = answered_both_ways(&lab).await;
    rt.shutdown().await;
    let grants = active(&lab, id).len();

    let again = signed_in(&lab).await;
    assert!(!again.account_changed && again.withdrawn.is_none());
    assert_eq!(again.record.account, first.record.account);
    assert_eq!(standing(&lab, id).len(), 1);
    assert_eq!(active(&lab, id).len(), grants);
    assert!(account_changes(&lab).is_empty());

    // A renewal keeps the account and records nothing.
    let fake = Arc::clone(lab.fake("tracker"));
    fake.set(|k| k.expires_in = Some(60));
    signed_in(&lab).await;
    fake.set(|k| k.expires_in = Some(3600));
    let (ok, result) = lab.call("tracker").await;
    assert!(ok, "{result}");
    assert!(fake.renewals() >= 1, "renewed");
    let kept = oath_runtime::mcp_sign_in::McpSessions::records(&lab.sessions())
        .unwrap()
        .remove(0);
    assert_eq!(kept.account, first.record.account);
    assert!(account_changes(&lab).is_empty());
    assert_eq!(standing(&lab, id).len(), 1);
}

// A judgment failing closed: a server that names no account cannot say it is
// the same person, so a sign-in after a sign-out naming none withdraws what was
// given; and so does a first sign-in naming one after a record that named none.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_naming_no_account_after_a_sign_out_withdraws_them() {
    let lab = lab_as("person-1").await;
    signed_in(&lab).await;
    let id = lab.extension_id("tracker");
    let rt = answered_both_ways(&lab).await;
    rt.shutdown().await;
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();

    lab.fake("tracker").set(|k| k.openid = false);
    let unnamed = signed_in(&lab).await;
    assert_eq!(unnamed.record.account, None);
    assert!(unnamed.account_changed);
    assert_eq!(unnamed.withdrawn.as_ref().map(|w| w.rules), Some(1));
    assert!(standing(&lab, id).is_empty());
    assert!(active(&lab, id).is_empty());

    // Unknown before, named now: a change again, though nothing is left.
    lab.fake("tracker").set(|k| k.openid = true);
    let named = signed_in(&lab).await;
    assert!(named.account_changed);
    assert_eq!(
        named.withdrawn,
        Some(oath_runtime::mcp_sign_in::Withdrawn::default())
    );
    assert_eq!(account_changes(&lab).len(), 2);
    // A change that withdrew nothing is not told as one that did.
    assert!(
        !asked_reason(&lab).await.contains("another account"),
        "nothing was withdrawn by the last sign-in"
    );
}

// What a change of account withdraws is the integration's alone: another
// integration's standing answer and grants stay.
#[tokio::test(flavor = "multi_thread")]
async fn another_integrations_answers_stay() {
    let lab = Lab::new(&["tracker", "vault"]).await;
    signed_in(&lab).await;
    let fake = Arc::clone(lab.fake("vault"));
    let open = move |url: &oath_core::secret::Secret| {
        let url = url.expose_to_send().to_owned();
        let fake = Arc::clone(&fake);
        std::thread::spawn(move || browse(&fake, &url));
    };
    lab.host()
        .sign_in_integration(
            "vault",
            LOCAL_USER,
            &SignInRequest::at(TokenPlace::File),
            &|_| {},
            &open,
        )
        .await
        .unwrap();
    let vault = lab.extension_id("vault");
    let rt = answered_both_ways_for(&lab, "mcp.vault.get_issue").await;
    rt.shutdown().await;
    let rules = standing(&lab, vault);
    let grants = active(&lab, vault);
    assert_eq!(rules.len(), 1);
    assert!(!grants.is_empty());

    lab.fake("tracker")
        .set(|k| k.subject = "person-2".to_owned());
    let changed = signed_in(&lab).await;
    assert_eq!(
        changed.withdrawn,
        Some(oath_runtime::mcp_sign_in::Withdrawn::default()),
        "nothing of the tracker's was given"
    );
    assert_eq!(standing(&lab, vault), rules);
    assert_eq!(active(&lab, vault), grants);
}

// A judgment: a server that lists `openid` but publishes no keys to check its
// ID token with is asked nothing more, and its sign-in goes on naming no
// account, rather than failing on a token it could not check.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_listing_openid_without_keys_is_asked_nothing_more() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let issuer = fake.issuer();
    fake.set(|k| {
        k.server_metadata = Some(crate::mcp_sign_in::canned_json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "registration_endpoint": format!("{issuer}/register"),
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["issues:read", "openid"],
        })));
    });
    let signed = signed_in(&lab).await;
    assert_eq!(signed.record.account, None);
    assert!(!signed.record.scopes.iter().any(|s| s == "openid"));
}

// `openid` is asked only where the server's metadata lists it, and the account
// is kept only from an ID token checked against the server's keys and this
// attempt's nonce.
#[tokio::test(flavor = "multi_thread")]
async fn openid_is_asked_only_where_the_server_lists_it() {
    let lab = Lab::new(&["tracker"]).await;
    lab.fake("tracker").set(|k| k.openid = false);
    let plain = signed_in(&lab).await;
    assert_eq!(plain.record.account, None);
    let authorize = |lab: &Lab| {
        lab.fake("tracker")
            .seen()
            .into_iter()
            .filter(|s| s.target == "/token" && s.body.contains("authorization_code"))
            .count()
    };
    assert_eq!(authorize(&lab), 1);
    assert!(!plain.record.scopes.iter().any(|s| s == "openid"));

    lab.fake("tracker").set(|k| k.openid = true);
    let named = signed_in(&lab).await;
    assert!(named.record.scopes.iter().any(|s| s == "openid"));
    assert!(
        named
            .record
            .account
            .as_deref()
            .is_some_and(|a| a.starts_with("blake3:"))
    );
    assert!(
        lab.fake("tracker")
            .seen()
            .iter()
            .any(|s| s.target == "/jwks"),
        "the ID token was checked against the server's keys"
    );
}

// A policy file's rule is the person's written file: a sign-in as another
// account does not touch it, and the person is told it still applies.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_files_rule_is_kept_and_named() {
    let lab = lab_as("person-1").await;
    signed_in(&lab).await;
    let id = lab.extension_id("tracker");
    let file = "/home/someone/.config/oath/policies/tracker.toml";
    let rule = PolicyRule {
        id: lab.writer.ids().next(),
        scope: PolicyScope::Principal {
            principal_id: LOCAL_USER,
        },
        effect: PolicyEffect::Allow,
        matcher: PolicyMatcher::Capability {
            capability: "integration.mcp.read".parse().unwrap(),
            resource: ResourceMatch::Scope {
                resource_scope: ResourceScope::Integration {
                    integration_id: id,
                    item: None,
                },
            },
        },
        constraints: oath_core::capability::GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: Some(file.to_owned()),
        created_at: lab.clock.now(),
        revoked_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                rule.created_at,
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
        )
        .unwrap();
    // A file's `DENY` for it still applies too, and restricts: nothing to
    // tell the person about.
    let denying = PolicyRule {
        id: lab.writer.ids().next(),
        effect: PolicyEffect::Deny,
        provenance: Some("/home/someone/.config/oath/policies/deny.toml".to_owned()),
        matcher: PolicyMatcher::Capability {
            capability: "integration.mcp.write".parse().unwrap(),
            resource: ResourceMatch::Scope {
                resource_scope: ResourceScope::Integration {
                    integration_id: id,
                    item: None,
                },
            },
        },
        ..rule.clone()
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                denying.created_at,
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&denying)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(denying.clone()))],
        )
        .unwrap();

    lab.fake("tracker")
        .set(|k| k.subject = "person-2".to_owned());
    let changed = signed_in(&lab).await;
    let withdrawn = changed.withdrawn.expect("a change of account");
    assert_eq!(withdrawn.rules, 0);
    assert_eq!(withdrawn.kept_files, [file]);
    let told = withdrawn.lines("tracker").join("\n");
    assert!(
        told.contains(file) && told.contains("still applies"),
        "{told}"
    );
    let kept = standing(&lab, id);
    assert_eq!(kept.len(), 2);
    assert!(
        kept.iter()
            .any(|k| k.id == rule.id && k.revoked_at.is_none())
    );
    assert!(
        kept.iter()
            .any(|k| k.id == denying.id && k.revoked_at.is_none())
    );
}

// A call held for the sign-in is authorized again when it wakes, and a sign-in
// as another account has withdrawn the session's grant that answered it before,
// so it is asked again, never sent under the earlier answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_call_is_asked_again_after_a_sign_in_as_another_account() {
    let lab = lab_as("person-1").await;
    signed_in(&lab).await;
    let rt = lab.runtime(&script());
    let session_id = rt.create_session("issues").await.unwrap();
    let outcome = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    let outcome = answered(
        &lab,
        &rt,
        session_id,
        outcome,
        ApprovalResolution::AllowedSession,
    )
    .await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    // The session's grant answers the next call; it is held for the
    // sign-in, nothing asked.
    let outcome = rt
        .prompt(session_id, "and issue 8", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.waiting_on_sign_in,
        Some(lab.extension_id("tracker"))
    );
    assert!(pending(&lab, session_id).is_empty());
    let sent = |lab: &Lab| {
        lab.fake("tracker")
            .seen()
            .iter()
            .filter(|s| s.body.contains("\"tools/call\""))
            .count()
    };
    let before = sent(&lab);

    lab.fake("tracker")
        .set(|k| k.subject = "person-2".to_owned());
    assert!(signed_in(&lab).await.account_changed);
    let outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    let asked = pending(&lab, session_id);
    assert_eq!(asked.len(), 1, "asked again: {asked:?}");
    assert!(
        asked[0].reason.contains("another account"),
        "{}",
        asked[0].reason
    );
    assert_eq!(sent(&lab), before, "nothing sent under the earlier answer");
    let outcome = answered(
        &lab,
        &rt,
        session_id,
        outcome,
        ApprovalResolution::AllowedOnce,
    )
    .await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(sent(&lab), before + 1, "sent once, once answered");
    rt.shutdown().await;
}

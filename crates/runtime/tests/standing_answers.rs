//! A person's standing answers listed with where each came from, and one
//! withdrawn so the next identical call asks again.
//!
//! A user rule asks before a file is read; the scripted model reads one in
//! each turn. The person answers `policy` once, which covers the next
//! turn's read; they list it, withdraw it, and the turn after asks again.

use std::sync::Arc;

use oath_core::capability::{
    ApprovalResolution, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer,
    GrantLifetime, GrantStatus, GrantSubject, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, ResourceMatch, ResourceScope,
};
use oath_core::event::{
    CapabilityGrantIssued, DomainEvent, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::host_commands::HostAuthority;
use oath_runtime::standing::AuthorityOrigin;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, grant as grant_repo, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let lab = Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        };
        lab.rule(PolicyEffect::RequireApproval, None);
        lab
    }

    fn runtime(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        // Every tool but reading, so an answer's rule is what lets a read
        // be made, and mints its grant on use.
        .granting(
            tool_capabilities()
                .into_iter()
                .filter(|c| *c != "filesystem.read"),
        )
        .unwrap();
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// A global user rule about reading a file, as a policy file's when
    /// `file` names one.
    fn rule(&self, effect: PolicyEffect, file: Option<&str>) -> PolicyRule {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect,
            matcher: PolicyMatcher::Capability {
                capability: "filesystem.read".parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: file.map(str::to_owned),
            created_at: self.clock.now(),
            revoked_at: None,
        };
        self.store(&rule);
        rule
    }

    fn store(&self, rule: &PolicyRule) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
            )
            .unwrap();
    }

    /// Record a grant held by `agent` with `principal`'s authority.
    fn grant(
        &self,
        agent: oath_core::ids::AgentId,
        principal: oath_core::ids::PrincipalId,
        issued_by: GrantIssuer,
        lifetime: GrantLifetime,
        parent: Option<oath_core::ids::GrantId>,
    ) -> CapabilityGrant {
        let grant = CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id: principal,
            subject: GrantSubject::Agent(agent),
            capability: "filesystem.read".parse().unwrap(),
            resource_scope: ResourceScope::Nothing,
            constraints: GrantConstraints::default(),
            issued_by,
            reason: "a test's".into(),
            parent_grant_id: parent,
            lifetime,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.clock.now(),
            expires_at: (lifetime == GrantLifetime::TimeLease).then(|| self.clock.now()),
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    self.clock.now(),
                    DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
                )
                .build(),
                vec![StateMutation::InsertCapabilityGrant(Box::new(
                    grant.clone(),
                ))],
            )
            .unwrap();
        grant
    }

    fn revoke(&self, grant: &CapabilityGrant) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    self.clock.now(),
                    DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                        grant_id: grant.id,
                        reason: "a test's".into(),
                    }),
                )
                .build(),
                vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
            )
            .unwrap();
    }

    fn authority(&self) -> HostAuthority {
        HostAuthority::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
    }

    fn questions(&self, session_id: SessionId) -> Vec<oath_core::capability::ApprovalRequest> {
        let reader = self.db.reader().unwrap();
        let task = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        approval::list_for_task(&reader, task).unwrap()
    }

    fn events(&self, session_id: SessionId) -> Vec<oath_core::event::EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
            .into_iter()
            .filter(|e| e.session_id.is_none() || e.session_id == Some(session_id))
            .collect()
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn read_call() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() }]
    })
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

// A `policy` answer's rule is listed with its provenance, the approval it
// answered, its session and when; withdrawn, it is recorded by
// `policy.rule.revoked` naming the person, the grants it minted go with it, and
// the next identical call asks again. A rule from a file is listed with its
// file and refused a withdrawal naming it; another principal's rule is neither
// listed nor withdrawn.
#[test]
fn a_withdrawn_standing_answer_makes_the_next_identical_call_ask_again() {
    let lab = Lab::new();
    let file_rule = lab.rule(PolicyEffect::Deny, Some("/etc/oath/policies/reads.toml"));
    let other = oath_core::principal::Principal {
        id: lab.writer.ids().next(),
        kind: oath_core::principal::PrincipalKind::User,
        display_name: Some("someone else".into()),
        tenant_scope: None,
        status: oath_core::principal::PrincipalStatus::Active,
        created_at: lab.clock.now(),
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleRevoked(oath_core::event::PolicyRuleRevoked {
                    rule_id: lab.writer.ids().next(),
                    reason: "a carrier event for the principal row; never read".into(),
                }),
            )
            .build(),
            vec![StateMutation::InsertPrincipal(Box::new(other.clone()))],
        )
        .unwrap();
    let theirs = PolicyRule {
        id: lab.writer.ids().next(),
        scope: PolicyScope::Principal {
            principal_id: other.id,
        },
        effect: PolicyEffect::Allow,
        matcher: PolicyMatcher::Capability {
            capability: "filesystem.write".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        provenance: None,
        ..file_rule.clone()
    };
    lab.store(&theirs);
    // The file's deny would refuse every read; it is withdrawn here as a
    // reload withdraws a rule its file no longer holds, after it is listed.
    let authority = lab.authority();
    let listed = authority.standing_rules(LOCAL_USER, false).unwrap();
    let from_file = listed
        .iter()
        .find(|r| r.rule.id == file_rule.id)
        .expect("a file's rule is listed");
    assert_eq!(
        from_file.origin,
        AuthorityOrigin::File {
            path: "/etc/oath/policies/reads.toml".into()
        }
    );
    assert!(
        !listed.iter().any(|r| r.rule.id == theirs.id),
        "another principal's standing answer is never listed"
    );
    let refused = authority
        .withdraw_rule(LOCAL_USER, file_rule.id, None)
        .unwrap_err();
    assert!(
        matches!(&refused, RuntimeError::Refused(why)
            if why.contains("/etc/oath/policies/reads.toml") && why.contains("editing the file")),
        "{refused:?}"
    );
    assert!(matches!(
        authority.withdraw_rule(LOCAL_USER, theirs.id, None),
        Err(RuntimeError::Refused(_))
    ));
    assert!(matches!(
        authority.withdraw_rule(LOCAL_USER, oath_core::ids::PolicyRuleId::generate(), None),
        Err(RuntimeError::NotFound(_))
    ));
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleRevoked(oath_core::event::PolicyRuleRevoked {
                    rule_id: file_rule.id,
                    reason: "its file no longer holds it".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokePolicyRule {
                rule_id: file_rule.id,
            }],
        )
        .unwrap();

    let runtime = lab.runtime(&[
        read_call(),
        text("it returns 42"),
        read_call(),
        text("still 42"),
        read_call(),
        text("asked again"),
    ]);
    let session_id = block_on(runtime.create_session("read the answer")).unwrap();
    let waited =
        block_on(runtime.prompt(session_id, "what does lib.rs return?", Cancellation::new()))
            .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    let question = lab.questions(session_id).pop().unwrap();
    let outcome = authority
        .resolve_approval(
            LOCAL_USER,
            question.id,
            ApprovalResolution::AllowedPolicy,
            Some("oath".into()),
        )
        .unwrap();
    let oath_execution::ApprovalOutcome::RuleCreated { rule } = outcome else {
        panic!("a standing answer is a rule");
    };
    let resumed = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);

    // Covered: the next turn's identical read asks nothing.
    let covered = block_on(runtime.prompt(session_id, "and again?", Cancellation::new())).unwrap();
    assert_eq!(covered.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.questions(session_id).len(), 1, "covered by the answer");

    let listed = authority.standing_rules(LOCAL_USER, false).unwrap();
    let answered = listed
        .iter()
        .find(|r| r.rule.id == rule.id)
        .expect("the answer's rule is listed");
    let AuthorityOrigin::Answer {
        approval_id,
        resolution,
        session_id: asked_in,
        answered_at,
    } = &answered.origin
    else {
        panic!("{:?}", answered.origin);
    };
    assert_eq!(*approval_id, question.id);
    assert_eq!(*resolution, Some(ApprovalResolution::AllowedPolicy));
    assert_eq!(*asked_in, Some(session_id));
    assert!(answered_at.is_some());
    assert!(
        !listed.iter().any(|r| r.rule.id == file_rule.id),
        "a withdrawn rule is listed only when asked for"
    );
    assert!(
        authority
            .standing_rules(LOCAL_USER, true)
            .unwrap()
            .iter()
            .any(|r| r.rule.id == file_rule.id && r.rule.revoked_at.is_some())
    );
    let minted: Vec<_> = grant_repo::list_active(&lab.db.reader().unwrap())
        .unwrap()
        .into_iter()
        .filter(|g| g.issued_by == (GrantIssuer::Policy { rule_id: rule.id }))
        .collect();
    assert!(
        minted
            .iter()
            .any(|g| g.lifetime == GrantLifetime::PersistentPolicyDerived),
        "the rule minted on use: {minted:?}"
    );
    let live = authority.live_grants(LOCAL_USER, Some(session_id)).unwrap();
    assert!(
        live.iter().any(|g| g.rule_id == Some(rule.id)
            && matches!(g.origin, AuthorityOrigin::Answer { approval_id, .. } if approval_id == question.id)),
        "a grant minted under the answer's rule says so: {live:?}"
    );
    assert!(
        live.iter()
            .any(|g| g.origin == AuthorityOrigin::DefaultSet && g.session_id == Some(session_id)),
        "the default set's grants are listed as the default set's"
    );
    assert!(
        authority
            .live_grants(LOCAL_USER, Some(SessionId::generate()))
            .unwrap()
            .is_empty(),
        "another session's filter lists none of this one's"
    );

    // A grant the rule stands behind for a call's own lifetime, not one it
    // minted to stand: its operation ends it, and the withdrawal leaves it.
    let root_agent = session::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .root_agent_id
        .unwrap();
    let not_standing = lab.grant(
        root_agent,
        LOCAL_USER,
        GrantIssuer::Policy { rule_id: rule.id },
        GrantLifetime::Session,
        None,
    );

    let another_rules = lab.grant(
        root_agent,
        LOCAL_USER,
        GrantIssuer::Policy {
            rule_id: lab.writer.ids().next(),
        },
        GrantLifetime::PersistentPolicyDerived,
        None,
    );

    let withdrawn = authority
        .withdraw_rule(LOCAL_USER, rule.id, Some(&"why ".repeat(1_000)))
        .unwrap();
    assert_eq!(withdrawn.rule_id, rule.id);
    assert!(!withdrawn.grants_revoked.is_empty());
    assert!(!withdrawn.grants_revoked.contains(&not_standing.id));
    let still = authority.live_grants(LOCAL_USER, Some(session_id)).unwrap();
    assert!(
        still.iter().any(|g| g.grant.id == not_standing.id)
            && still.iter().any(|g| g.grant.id == another_rules.id)
            && still
                .iter()
                .any(|g| g.origin == AuthorityOrigin::DefaultSet),
        "only what the rule minted on use is revoked with it: {still:?}"
    );
    let events = lab.events(session_id);
    let revoked = events
        .iter()
        .find(|e| matches!(&e.payload, DomainEvent::PolicyRuleRevoked(r) if r.rule_id == rule.id))
        .expect("policy.rule.revoked recorded");
    assert_eq!(
        revoked.principal_id,
        Some(LOCAL_USER),
        "the person withdrew it"
    );
    let DomainEvent::PolicyRuleRevoked(payload) = &revoked.payload else {
        unreachable!()
    };
    assert!(
        payload.reason.len() <= oath_runtime::host_commands::MAX_REASON_BYTES,
        "a reason is bounded"
    );
    for grant in &withdrawn.grants_revoked {
        assert!(events.iter().any(|e| matches!(&e.payload,
            DomainEvent::CapabilityGrantRevoked(r) if r.grant_id == *grant)
            && e.causation_id == Some(revoked.id)));
    }
    assert!(
        !authority
            .live_grants(LOCAL_USER, None)
            .unwrap()
            .iter()
            .any(|g| g.rule_id == Some(rule.id)
                && g.grant.lifetime == GrantLifetime::PersistentPolicyDerived),
        "no grant the rule minted on use is listed live"
    );
    assert!(
        !authority
            .standing_rules(LOCAL_USER, false)
            .unwrap()
            .iter()
            .any(|r| r.rule.id == rule.id)
    );
    assert!(matches!(
        authority.withdraw_rule(LOCAL_USER, rule.id, None),
        Err(RuntimeError::Refused(why)) if why.contains("already withdrawn")
    ));

    // The next identical call asks again.
    let asked = block_on(runtime.prompt(session_id, "once more?", Cancellation::new())).unwrap();
    assert_eq!(asked.outcome, LoopOutcome::Waiting, "asked again");
    assert_eq!(lab.questions(session_id).len(), 2);
}

// What is listed and withdrawn is the person's own. Another principal's
// standing answer is neither listed nor withdrawn, though it answered a
// question; a rule the host made for another act is listed as such and refused
// a withdrawal naming how it is undone; another principal's grant, a grant past
// its time and one whose parent was revoked are never listed live, while a live
// answer's grant is, naming its approval.
#[test]
fn only_the_persons_own_rules_and_live_grants_are_listed_and_withdrawn() {
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("42")]);
    let session_id = block_on(runtime.create_session("read the answer")).unwrap();
    block_on(runtime.prompt(session_id, "what does lib.rs return?", Cancellation::new())).unwrap();
    let question = lab.questions(session_id).pop().unwrap();
    let authority = lab.authority();
    let root_agent = session::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .root_agent_id
        .unwrap();
    let other = oath_core::principal::Principal {
        id: lab.writer.ids().next(),
        kind: oath_core::principal::PrincipalKind::User,
        display_name: Some("someone else".into()),
        tenant_scope: None,
        status: oath_core::principal::PrincipalStatus::Active,
        created_at: lab.clock.now(),
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleRevoked(oath_core::event::PolicyRuleRevoked {
                    rule_id: lab.writer.ids().next(),
                    reason: "a carrier event for the principal row; never read".into(),
                }),
            )
            .build(),
            vec![StateMutation::InsertPrincipal(Box::new(other.clone()))],
        )
        .unwrap();
    let host_made = lab.rule(PolicyEffect::Allow, None);
    let theirs = PolicyRule {
        id: lab.writer.ids().next(),
        scope: PolicyScope::Principal {
            principal_id: other.id,
        },
        approved_by: Some(question.id),
        ..host_made.clone()
    };
    lab.store(&theirs);

    let listed = authority.standing_rules(LOCAL_USER, false).unwrap();
    assert!(!listed.iter().any(|r| r.rule.id == theirs.id));
    assert_eq!(
        listed
            .iter()
            .find(|r| r.rule.id == host_made.id)
            .map(|r| &r.origin),
        Some(&AuthorityOrigin::Host)
    );
    assert!(matches!(
        authority.withdraw_rule(LOCAL_USER, theirs.id, None),
        Err(RuntimeError::Refused(why)) if why.contains("not a standing answer of yours")
    ));
    assert!(matches!(
        authority.withdraw_rule(LOCAL_USER, host_made.id, None),
        Err(RuntimeError::Refused(why)) if why.contains("undoing that act")
    ));

    let answered = lab.grant(
        root_agent,
        LOCAL_USER,
        GrantIssuer::Approval {
            approval_id: question.id,
        },
        GrantLifetime::Session,
        None,
    );
    let someone_elses = lab.grant(
        root_agent,
        other.id,
        GrantIssuer::Approval {
            approval_id: question.id,
        },
        GrantLifetime::Session,
        None,
    );
    let lapsed = lab.grant(
        root_agent,
        LOCAL_USER,
        GrantIssuer::Approval {
            approval_id: question.id,
        },
        GrantLifetime::TimeLease,
        None,
    );
    let parent = lab.grant(
        root_agent,
        LOCAL_USER,
        GrantIssuer::Approval {
            approval_id: question.id,
        },
        GrantLifetime::Session,
        None,
    );
    let orphan = lab.grant(
        root_agent,
        LOCAL_USER,
        GrantIssuer::Delegation {
            parent_grant_id: parent.id,
        },
        GrantLifetime::Session,
        Some(parent.id),
    );
    lab.revoke(&parent);
    let live = authority.live_grants(LOCAL_USER, None).unwrap();
    let ids: Vec<_> = live.iter().map(|g| g.grant.id).collect();
    assert!(ids.contains(&answered.id), "{live:?}");
    for (gone, why) in [
        (someone_elses.id, "another principal's"),
        (lapsed.id, "past its time"),
        (orphan.id, "its parent revoked"),
        (parent.id, "revoked"),
    ] {
        assert!(!ids.contains(&gone), "a grant {why} is not live");
    }
    let shown = live.iter().find(|g| g.grant.id == answered.id).unwrap();
    assert!(matches!(
        shown.origin,
        AuthorityOrigin::Answer { approval_id, session_id: Some(s), .. }
            if approval_id == question.id && s == session_id
    ));
}

//! A remote integration's stored credential binding, resolved: by name, for its
//! own integration only, and only while `ACTIVE`.

use std::sync::Arc;

use oath_core::event::{
    CredentialBindingRecorded, CredentialBindingRevoked, DomainEvent, NewEvent, StreamRef,
};
use oath_core::inference::{CredentialBinding, CredentialSource, CredentialStatus, CredentialType};
use oath_core::principal::{LOCAL_USER, Principal, PrincipalKind, PrincipalStatus};
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::credential::{
    CredentialError, CredentialResolver, Secret, StoredCredentialError, resolve_stored,
};
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

/// Answers with the binding's name and how many sources it was given, so a
/// test sees exactly what reached the resolver.
#[derive(Debug)]
struct Echo;

impl CredentialResolver for Echo {
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new(format!("{name}:{}", sources.len())))
    }
}

fn store() -> (
    crate::common::Scratch,
    Arc<Database>,
    EventWriter,
    Arc<FixedClock>,
) {
    let dir = crate::common::tempdir().unwrap();
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 16);
    (dir, db, writer, clock)
}

fn record(writer: &EventWriter, clock: &FixedClock, binding: &CredentialBinding, first: bool) {
    let mut mutations = Vec::new();
    if first {
        mutations.push(StateMutation::InsertPrincipal(Box::new(Principal {
            id: LOCAL_USER,
            kind: PrincipalKind::User,
            display_name: Some("local".into()),
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: clock.now(),
        })));
    }
    mutations.push(StateMutation::RecordCredentialBinding(Box::new(
        binding.clone(),
    )));
    writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::CredentialBindingRecorded(CredentialBindingRecorded {
                    binding: binding.clone(),
                }),
            )
            .build(),
            mutations,
        )
        .unwrap();
}

fn binding(name: &str, integration: &str) -> CredentialBinding {
    CredentialBinding {
        destinations: Vec::new(),
        reveal: false,
        injection: None,
        id: oath_core::ids::CredentialBindingId::generate(),
        name: name.into(),
        credential_type: CredentialType::ApiKey,
        provider_or_integration: integration.into(),
        principal_id: LOCAL_USER,
        storage_ref: vec![
            CredentialSource::Keyring {
                service: "oath".into(),
                account: name.into(),
            },
            CredentialSource::Environment {
                variable: "TOKEN".into(),
            },
        ],
        policy_tags: Vec::new(),
        status: CredentialStatus::Active,
    }
}

// A binding is resolved from its stored sources, by its name.
#[test]
fn a_stored_binding_is_resolved_from_its_sources() {
    let (_dir, db, writer, clock) = store();
    record(&writer, &clock, &binding("github", "github"), true);
    let secret = resolve_stored(&db, &Echo, "github", "github").unwrap();
    assert_eq!(secret.expose_to_send(), "github:2");
}

// A binding's name in an integration's configuration may be a trusted
// project's text: it reaches only a binding declared for that integration.
#[test]
fn a_binding_for_another_integration_is_refused() {
    let (_dir, db, writer, clock) = store();
    record(&writer, &clock, &binding("github", "github"), true);
    assert!(matches!(
        resolve_stored(&db, &Echo, "github", "tracker"),
        Err(StoredCredentialError::OtherIntegration { .. })
    ));
}

// A provider's key is never handed to an integration, even one named as its
// deployment is.
#[test]
fn a_deployments_binding_is_refused_to_an_integration_of_the_same_name() {
    let (_dir, db, writer, clock) = store();
    let target = oath_core::inference::deployment_binding_target("local");
    record(&writer, &clock, &binding("provider-key", &target), true);
    assert!(matches!(
        resolve_stored(&db, &Echo, "provider-key", "local"),
        Err(StoredCredentialError::OtherIntegration { .. })
    ));
}

// A revoked binding, or none at all, resolves nothing.
#[test]
fn a_revoked_or_unknown_binding_resolves_nothing() {
    let (_dir, db, writer, clock) = store();
    let github = binding("github", "github");
    record(&writer, &clock, &github, true);
    writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::CredentialBindingRevoked(CredentialBindingRevoked {
                    binding_id: github.id,
                    name: github.name.clone(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCredentialBinding(github.id)],
        )
        .unwrap();
    assert!(matches!(
        resolve_stored(&db, &Echo, "github", "github"),
        Err(StoredCredentialError::Unknown(_))
    ));
    assert!(matches!(
        resolve_stored(&db, &Echo, "missing", "github"),
        Err(StoredCredentialError::Unknown(_))
    ));
}

// A binding for processes, recorded `process:<name>`, is never handed to an
// integration, a deployment or a plugin's destination, whatever name each asks
// with, its own included.
#[test]
fn a_binding_for_processes_is_refused_to_every_other_kind_of_target() {
    let (_dir, db, writer, clock) = store();
    let target = oath_core::process::process_binding_target("gh-token");
    let mut process = binding("gh-token", &target);
    process.reveal = true;
    record(&writer, &clock, &process, true);
    for asked in [
        "gh-token".to_owned(),
        "github".to_owned(),
        oath_core::inference::deployment_binding_target("gh-token"),
        oath_core::plugin::plugin_binding_target("gh-token"),
    ] {
        assert!(
            matches!(
                resolve_stored(&db, &Echo, "gh-token", &asked),
                Err(StoredCredentialError::OtherIntegration { .. })
            ),
            "{asked}"
        );
    }
}

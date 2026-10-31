//! What was found, recorded.
//!
//! One source and location has one record. An extension found for the first
//! time, or found again with another identity, is recorded with
//! `extension.installed`; a project's executable skill or integration, or an
//! editor's server, whose digest no longer matches the one a person enabled is disabled in the same
//! commit, by `extension.disabled` with the cause `DIGEST_CHANGED`, until a
//! person enables it again. So is a remote agent whose configuration
//! changed, from any source: the card it was read with is dropped, since it
//! was read under the old one, and a person enables it again at the card
//! read next. An extension recorded and no longer found keeps its record, which a later find reuses; it is not
//! offered while absent, since what is offered is what [`crate::discovery`] found.
//!
//! Credential bindings declared in configuration are stored the same way, on
//! the system stream: a new or changed one with `credential.binding.recorded`,
//! one no longer declared revoked with `credential.binding.revoked`.

use oath_core::event::{
    CredentialBindingRecorded, CredentialBindingRevoked, DisableCause, DomainEvent,
    ExtensionDisabled, ExtensionInstalled, InstallCause, NewEvent, StreamRef,
};
use oath_core::extension::{
    Extension, ExtensionClass, ExtensionSource, ExtensionStatus, Integration,
};
use oath_core::ids::{CredentialBindingId, ExtensionId, PrincipalId};
use oath_core::inference::{CredentialBinding, CredentialStatus};
use oath_core::remote_agent::RemoteAgent;
use oath_core::time::Clock;
use oath_store::repository::{credential, extension};
use oath_store::{Database, EventWriter, StateMutation, StoreResult};

use crate::credentials::Declared;

/// The local user's display name, as the runtime records it.
const LOCAL_PRINCIPAL: &str = "local";
use crate::discovery::{Discovery, Found, FoundKind};

/// What a sync did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Extensions recorded as installed: new, or found with a new identity.
    pub installed: Vec<ExtensionId>,
    /// A project's code disabled because its digest changed.
    pub disabled: Vec<ExtensionId>,
    /// Extensions found as recorded.
    pub unchanged: usize,
    /// Bindings recorded, new or changed.
    pub bindings_recorded: Vec<CredentialBindingId>,
    /// Bindings revoked because no longer declared.
    pub bindings_revoked: Vec<CredentialBindingId>,
}

/// Bring the stored extensions and credential bindings into line with
/// `discovery`. Bindings are stored for `principal`, the host's person.
///
/// # Errors
///
/// Returns the store's error if a record cannot be committed.
pub fn sync(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    discovery: &Discovery,
    principal: PrincipalId,
) -> StoreResult<SyncReport> {
    let mut report = SyncReport::default();
    for found in &discovery.found {
        sync_extension(db, writer, clock, found, &mut report)?;
    }
    sync_bindings(
        db,
        writer,
        clock,
        &discovery.credentials.bindings,
        principal,
        &mut report,
    )?;
    Ok(report)
}

/// Record one finding, as [`sync`] records each: an editor's server, which no
/// discovery finds.
///
/// # Errors
///
/// Returns the store's error if a record cannot be committed.
pub fn record(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    found: &Found,
) -> StoreResult<SyncReport> {
    let mut report = SyncReport::default();
    sync_extension(db, writer, clock, found, &mut report)?;
    Ok(report)
}

fn sync_extension(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    found: &Found,
    report: &mut SyncReport,
) -> StoreResult<()> {
    let now = clock.now();
    let stored = extension::find(&db.reader()?, found.source, &found.location)?;
    let (mut record, cause) = match stored {
        Some(stored) if stored.identity == found.identity => {
            report.unchanged += 1;
            return Ok(());
        }
        Some(stored) => (stored, InstallCause::Discovered),
        None => (
            Extension {
                id: writer.ids().next(),
                identity: found.identity.clone(),
                source: found.source,
                location: found.location.clone(),
                workspace_id: found.workspace_id,
                status: ExtensionStatus::Available,
                session_id: found.session_id,
                enabled_digest: None,
                installed_identity: None,
                created_at: now,
                updated_at: now,
            },
            InstallCause::Discovered,
        ),
    };
    record.identity = found.identity.clone();
    record.updated_at = now;
    // What a person installed runs until they install again: an executable
    // skill's and a runtime plugin's are kept when a new version is found.
    if !matches!(
        record.identity.class,
        ExtensionClass::ExecutableSkill | ExtensionClass::RuntimePlugin
    ) {
        record.installed_identity = None;
    }
    let remote_agent = matches!(found.kind, FoundKind::RemoteAgent { .. });
    let digest_changed = if remote_agent {
        // Found with another identity: its configuration changed.
        record.status == ExtensionStatus::Enabled
    } else {
        matches!(
            record.source,
            ExtensionSource::Project | ExtensionSource::Editor
        ) && record.identity.class != ExtensionClass::DeclarativeSkill
            && record.status == ExtensionStatus::Enabled
            && record.enabled_digest.as_ref() != Some(&record.identity.digest)
    };
    if digest_changed {
        record.status = ExtensionStatus::Disabled;
    }

    let mut mutations = vec![StateMutation::RecordExtension(Box::new(record.clone()))];
    if let FoundKind::Integration { name, config } = &found.kind {
        let kept = extension::get_integration(&db.reader()?, record.id)?;
        mutations.push(StateMutation::RecordIntegration(Box::new(Integration {
            extension_id: record.id,
            name: name.clone(),
            config: (**config).clone(),
            catalog_version: kept.as_ref().map_or(0, |i| i.catalog_version),
            protocol_version: kept.as_ref().and_then(|i| i.protocol_version.clone()),
            server_description: kept.and_then(|i| i.server_description),
        })));
    }
    if let FoundKind::RemoteAgent { name, config } = &found.kind {
        let kept = extension::get_remote_agent(&db.reader()?, record.id)?;
        mutations.push(StateMutation::RecordRemoteAgent(Box::new(RemoteAgent {
            extension_id: record.id,
            name: name.clone(),
            config: (**config).clone(),
            card: None,
            card_version: kept.map_or(0, |a| a.card_version),
        })));
    }
    let stream = StreamRef::extension(record.id);
    let mut commits = vec![(
        NewEvent::builder(
            stream.clone(),
            now,
            DomainEvent::ExtensionInstalled(ExtensionInstalled {
                extension_id: record.id,
                identity: record.identity.clone(),
                source: record.source,
                cause,
            }),
        )
        .build(),
        mutations,
    )];
    if digest_changed {
        commits.push((
            NewEvent::builder(
                stream,
                now,
                DomainEvent::ExtensionDisabled(ExtensionDisabled {
                    extension_id: record.id,
                    identity: record.identity.clone(),
                    cause: DisableCause::DigestChanged,
                    disabled_by: None,
                }),
            )
            .build(),
            Vec::new(),
        ));
        report.disabled.push(record.id);
    }
    writer.commit_all(commits)?;
    report.installed.push(record.id);
    Ok(())
}

fn sync_bindings(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    declared: &[Declared],
    principal: PrincipalId,
    report: &mut SyncReport,
) -> StoreResult<()> {
    let stored = credential::list(&db.reader()?)?;
    for declaration in declared {
        let existing = stored.iter().find(|b| b.name == declaration.name);
        let binding = CredentialBinding {
            id: existing.map_or_else(|| writer.ids().next(), |b| b.id),
            name: declaration.name.clone(),
            credential_type: declaration.credential_type,
            provider_or_integration: declaration.target.recorded(),
            principal_id: existing.map_or(principal, |b| b.principal_id),
            storage_ref: declaration.storage_ref.clone(),
            policy_tags: existing.map(|b| b.policy_tags.clone()).unwrap_or_default(),
            status: CredentialStatus::Active,
            destinations: declaration.destinations.clone(),
            reveal: declaration.reveal,
            injection: declaration.injection.clone(),
        };
        if existing == Some(&binding) {
            continue;
        }
        let mut mutations = local_user_if_new(db, clock, binding.principal_id)?;
        mutations.push(StateMutation::RecordCredentialBinding(Box::new(
            binding.clone(),
        )));
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::CredentialBindingRecorded(CredentialBindingRecorded {
                    binding: binding.clone(),
                }),
            )
            .build(),
            mutations,
        )?;
        report.bindings_recorded.push(binding.id);
    }
    for binding in &stored {
        if binding.status == CredentialStatus::Revoked
            || declared.iter().any(|d| d.name == binding.name)
        {
            continue;
        }
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::CredentialBindingRevoked(CredentialBindingRevoked {
                    binding_id: binding.id,
                    name: binding.name.clone(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCredentialBinding(binding.id)],
        )?;
        report.bindings_revoked.push(binding.id);
    }
    Ok(())
}

/// The local user's principal, recorded with the first binding stored for
/// it when no session has recorded it yet: bindings are read when a host is
/// built, which can come before any session. Only the local user is recorded
/// this way; any other principal must already exist, because naming one into
/// existence is authority arriving from a request.
pub(crate) fn local_user_if_new(
    db: &Database,
    clock: &dyn Clock,
    principal: PrincipalId,
) -> StoreResult<Vec<StateMutation>> {
    if principal != oath_core::principal::LOCAL_USER
        || oath_store::repository::principal::get(&db.reader()?, principal)?.is_some()
    {
        return Ok(Vec::new());
    }
    Ok(vec![StateMutation::InsertPrincipal(Box::new(
        oath_core::principal::Principal {
            id: principal,
            kind: oath_core::principal::PrincipalKind::User,
            display_name: Some(LOCAL_PRINCIPAL.to_owned()),
            tenant_scope: None,
            status: oath_core::principal::PrincipalStatus::Active,
            created_at: clock.now(),
        },
    ))])
}

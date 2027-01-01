//! The records adds: extensions, integrations and their catalogs, an agent's
//! selections and activations, credential bindings, and the extension an
//! approval names; resources, prompts and OAuth bindings. Each is written
//! through the event writer and read back whole.

use crate::common;

use std::time::Duration;

use common::{Bootstrap, Harness};

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    ApprovalRequest, ApprovalRisk, ApprovalStatus, Capability, ResourceScope,
};
use oath_core::event::{
    ApprovalRequested, CredentialBindingRecorded, CredentialBindingRevoked, DisableCause,
    DomainEvent, ExtensionDisabled, ExtensionEnabled, ExtensionInstalled, InstallCause,
    IntegrationCatalogUpdated, NewEvent, SkillActivated, SkillReferenceLoaded, StreamRef,
    WorkspaceCreated,
};
use oath_core::extension::{
    Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus, Integration,
    IntegrationConfig, IntegrationPrompt, IntegrationResource, IntegrationSelection,
    IntegrationTool, IntegrationTransport, PromptArgument, SkillActivation, ToolClassification,
    WorkspaceRequest,
};
use oath_core::ids::{CredentialBindingId, ExtensionId, WorkspaceId};
use oath_core::inference::{
    CredentialBinding, CredentialInjection, CredentialSource, CredentialStatus, CredentialType,
};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_store::artifact::ArtifactStore as _;
use oath_store::repository::{approval, credential, extension};
use oath_store::{StateMutation, StoreError};

fn hash(byte: u8) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
}

fn commit(
    h: &Harness,
    stream: StreamRef,
    payload: DomainEvent,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(stream, h.now(), payload)
                .id(h.world.next_id())
                .build(),
            mutations,
        )
        .map(|_| ())
}

fn root(h: &Harness) -> WorkspaceId {
    let workspace = Workspace {
        id: h.world.next_id(),
        backend: WorkspaceBackendKind::HostDirectory,
        host_path: Some("/repo".into()),
        base_ref: None,
        base_manifest_artifact_id: None,
        parent_workspace_id: None,
        mode: WorkspaceMode::LiveRw,
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: h.now(),
        ended_at: None,
    };
    commit(
        h,
        StreamRef::workspace(workspace.id),
        DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
        vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
    )
    .unwrap();
    workspace.id
}

fn identity(class: ExtensionClass, name: &str, digest: u8) -> ExtensionIdentity {
    ExtensionIdentity {
        class,
        publisher: "user".into(),
        name: name.into(),
        version: "0.0.0".into(),
        digest: hash(digest),
    }
}

fn found(
    h: &Harness,
    class: ExtensionClass,
    name: &str,
    source: ExtensionSource,
    workspace_id: Option<WorkspaceId>,
) -> Extension {
    Extension {
        id: h.world.next_id(),
        identity: identity(class, name, 1),
        source,
        location: format!("/config/{name}"),
        workspace_id,
        status: ExtensionStatus::Available,
        session_id: None,
        enabled_digest: None,
        installed_identity: None,
        created_at: h.now(),
        updated_at: h.now(),
    }
}

fn install(h: &Harness, extension: &Extension) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            source: extension.source,
            cause: InstallCause::Discovered,
        }),
        vec![StateMutation::RecordExtension(Box::new(extension.clone()))],
    )
}

fn config() -> IntegrationConfig {
    IntegrationConfig {
        transport: IntegrationTransport::Stdio,
        command: vec!["/usr/bin/github-mcp".into()],
        directory: None,
        url: None,
        credential: None,
        header: None,
        description: None,
        workspace: WorkspaceRequest::None,
        read: vec!["get_issue".into()],
        include: vec!["*".into()],
        exclude: Vec::new(),
        resources: true,
        prompts: true,
        data: None,
        declared: oath_core::extension::LaunchDeclaration::default(),
        pin: Vec::new(),
    }
}

/// A user integration, recorded with its configuration.
fn integration(h: &Harness, name: &str) -> Extension {
    let extension = found(
        h,
        ExtensionClass::ExternalIntegration,
        name,
        ExtensionSource::User,
        None,
    );
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            source: extension.source,
            cause: InstallCause::Discovered,
        }),
        vec![
            StateMutation::RecordExtension(Box::new(extension.clone())),
            StateMutation::RecordIntegration(Box::new(Integration {
                extension_id: extension.id,
                name: name.into(),
                config: config(),
                catalog_version: 0,
                protocol_version: None,
                server_description: None,
                program: Vec::new(),
            })),
        ],
    )
    .unwrap();
    extension
}

fn tool(extension_id: ExtensionId, integration: &str, remote: &str) -> IntegrationTool {
    IntegrationTool {
        extension_id,
        remote_name: remote.into(),
        local_name: oath_core::extension::mcp_tool_name(integration, remote),
        description: format!("{remote} does a thing"),
        input_schema: serde_json::json!({"type": "object"}),
        annotations: serde_json::json!({"readOnlyHint": true}),
        classification: config().classify(remote),
        catalog_version: 0,
        available: true,
        definition_digest: None,
        accepted_digest: None,
        accepted: None,
    }
}

fn list_catalog(
    h: &Harness,
    extension: &Extension,
    version: u64,
    tools: Vec<IntegrationTool>,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::IntegrationCatalogUpdated(IntegrationCatalogUpdated {
            changed: Vec::new(),
            changed_unnamed: 0,
            prompts: 0,
            resources: 0,
            extension_id: extension.id,
            identity: extension.identity.clone(),
            catalog_version: version,
            listed: u32::try_from(tools.len()).unwrap(),
            added: 0,
            removed: 0,
        }),
        vec![StateMutation::ReplaceIntegrationCatalog {
            prompts: Vec::new(),
            resources: Vec::new(),
            extension_id: extension.id,
            catalog_version: version,
            protocol_version: Some("2025-06-18".into()),
            server_description: Some("GitHub".into()),
            tools,
        }],
    )
}

// One source and location has one record; what is found again there updates it,
// keeping its first `created_at`, and it reads back whole.
#[test]
fn an_extension_is_one_record_per_source_and_location() {
    let h = Harness::new();
    let first = found(
        &h,
        ExtensionClass::DeclarativeSkill,
        "release-review",
        ExtensionSource::User,
        None,
    );
    install(&h, &first).unwrap();

    let mut again = first.clone();
    again.identity.digest = hash(2);
    again.identity.version = "1.1.0".into();
    again.created_at = h.now().saturating_add(Duration::from_secs(60));
    again.updated_at = h.now().saturating_add(Duration::from_secs(60));
    install(&h, &again).unwrap();

    let connection = h.db.reader().unwrap();
    let stored = extension::get(&connection, first.id).unwrap().unwrap();
    assert_eq!(stored.identity, again.identity);
    assert_eq!(stored.created_at, first.created_at, "created_at is kept");
    assert_eq!(stored.updated_at, again.updated_at);
    assert_eq!(
        extension::find(&connection, ExtensionSource::User, &first.location)
            .unwrap()
            .map(|e| e.id),
        Some(first.id)
    );

    let mut second = first.clone();
    second.id = h.world.next_id();
    assert!(
        matches!(install(&h, &second), Err(StoreError::AlreadyExists { .. })),
        "a second record of one place is refused"
    );

    let mut moved = first.clone();
    moved.location = "/elsewhere".into();
    assert!(
        matches!(
            install(&h, &moved),
            Err(StoreError::InvalidTransition { .. })
        ),
        "a record does not move to another place"
    );
    assert_eq!(extension::list(&connection).unwrap().len(), 1);
}

// The table holds the record's rules, so a row the domain would refuse cannot
// be stored by a writer that skipped the check.
#[test]
fn the_extensions_table_refuses_what_the_domain_refuses() {
    let h = Harness::new();
    let root = root(&h);
    let raw = |sql: &str| {
        rusqlite::Connection::open(h.dir.path().join("state.db"))
            .unwrap()
            .execute(sql, [])
    };
    let insert = |source: &str, workspace: &str, class: &str, status: &str, extra: &str| {
        format!(
            "INSERT INTO extensions (id, class, publisher, name, version, digest, source, \
             location, workspace_id, status, enabled_digest, installed_identity, created_at, \
             updated_at) VALUES ('{}', '{class}', 'p', 'n', '0.0.0', '{}', '{source}', \
             '/x/{}', {workspace}, '{status}', {extra}, '2026-01-01T00:00:00Z', \
             '2026-01-01T00:00:00Z')",
            ExtensionId::generate(),
            hash(1),
            ExtensionId::generate(),
        )
    };
    let root = format!("'{root}'");
    assert!(
        raw(&insert(
            "USER",
            "NULL",
            "EXTERNAL_INTEGRATION",
            "AVAILABLE",
            "NULL, NULL"
        ))
        .is_ok()
    );
    for (why, sql) in [
        (
            "a project's extension names its root",
            insert(
                "PROJECT",
                "NULL",
                "EXTERNAL_INTEGRATION",
                "AVAILABLE",
                "NULL, NULL",
            ),
        ),
        (
            "only a project's extension names a root",
            insert(
                "USER",
                &root,
                "EXTERNAL_INTEGRATION",
                "AVAILABLE",
                "NULL, NULL",
            ),
        ),
        (
            "a project's enabled extension keeps its digest",
            insert(
                "PROJECT",
                &root,
                "EXTERNAL_INTEGRATION",
                "ENABLED",
                "NULL, NULL",
            ),
        ),
        (
            "only an executable skill is installed",
            insert(
                "USER",
                "NULL",
                "DECLARATIVE_SKILL",
                "AVAILABLE",
                "NULL, '{}'",
            ),
        ),
        // A plugin is the system's or the person's, and runs only at the digest
        // a person enabled.
        (
            "a project's runtime plugin is never stored",
            insert(
                "PROJECT",
                &root,
                "RUNTIME_PLUGIN",
                "AVAILABLE",
                "NULL, NULL",
            ),
        ),
        (
            "an enabled runtime plugin keeps the digest a person enabled",
            insert("USER", "NULL", "RUNTIME_PLUGIN", "ENABLED", "NULL, NULL"),
        ),
    ] {
        assert!(raw(&sql).is_err(), "{why}");
    }
}

// A person's enable and disable are recorded on the extension, with the digest
// enabled, and read back.
#[test]
fn a_persons_enable_and_disable_are_recorded() {
    let h = Harness::new();
    let b: Bootstrap = h.bootstrap();
    let root = root(&h);
    let mut project = found(
        &h,
        ExtensionClass::ExternalIntegration,
        "tracker",
        ExtensionSource::Project,
        Some(root),
    );
    install(&h, &project).unwrap();
    assert!(!project.takes_part());

    project.status = ExtensionStatus::Enabled;
    project.enabled_digest = Some(project.identity.digest.clone());
    commit(
        &h,
        StreamRef::extension(project.id),
        DomainEvent::ExtensionEnabled(ExtensionEnabled {
            extension_id: project.id,
            identity: project.identity.clone(),
            enabled_by: b.principal_id,
            reach: None,
        }),
        vec![StateMutation::RecordExtension(Box::new(project.clone()))],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    let stored = extension::get(&connection, project.id).unwrap().unwrap();
    assert!(stored.takes_part());

    project.status = ExtensionStatus::Disabled;
    commit(
        &h,
        StreamRef::extension(project.id),
        DomainEvent::ExtensionDisabled(ExtensionDisabled {
            extension_id: project.id,
            identity: project.identity.clone(),
            cause: DisableCause::Person,
            disabled_by: Some(b.principal_id),
        }),
        vec![StateMutation::RecordExtension(Box::new(project.clone()))],
    )
    .unwrap();
    let stored = extension::get(&connection, project.id).unwrap().unwrap();
    assert_eq!(stored.status, ExtensionStatus::Disabled);
    assert!(!stored.takes_part());
}

// An executable skill's installed identity is kept apart from what was last
// found, and reads back.
#[test]
fn an_executable_skills_installed_identity_is_kept_apart() {
    let h = Harness::new();
    let mut skill = found(
        &h,
        ExtensionClass::ExecutableSkill,
        "release-audit",
        ExtensionSource::User,
        None,
    );
    skill.installed_identity = Some(skill.identity.clone());
    install(&h, &skill).unwrap();
    skill.identity = identity(ExtensionClass::ExecutableSkill, "release-audit", 3);
    install(&h, &skill).unwrap();
    let connection = h.db.reader().unwrap();
    let stored = extension::get(&connection, skill.id).unwrap().unwrap();
    assert_eq!(stored.identity.digest, hash(3));
    assert_eq!(stored.installed_identity.unwrap().digest, hash(1));
}

// A catalog is replaced whole; a tool its server no longer lists is kept
// unavailable; an older listing never replaces a newer one; the server's
// revision and description are recorded.
#[test]
fn a_catalog_is_replaced_whole_and_keeps_what_disappeared() {
    let h = Harness::new();
    let github = integration(&h, "github");
    list_catalog(
        &h,
        &github,
        1,
        vec![
            tool(github.id, "github", "get_issue"),
            tool(github.id, "github", "create_issue"),
        ],
    )
    .unwrap();
    list_catalog(&h, &github, 2, vec![tool(github.id, "github", "get_issue")]).unwrap();

    let connection = h.db.reader().unwrap();
    let all = extension::tools(&connection, github.id, false).unwrap();
    assert_eq!(all.len(), 2);
    let available = extension::tools(&connection, github.id, true).unwrap();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].remote_name, "get_issue");
    assert_eq!(available[0].catalog_version, 2);
    assert_eq!(available[0].classification, ToolClassification::Read);
    assert_eq!(available[0].annotations["readOnlyHint"], true);

    let gone = extension::find_tool(&connection, "mcp.github.create_issue")
        .unwrap()
        .unwrap();
    assert!(!gone.available, "a disappeared tool is found, unavailable");
    assert_eq!(gone.classification, ToolClassification::Write);

    let stored = extension::get_integration(&connection, github.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.catalog_version, 2);
    assert_eq!(stored.protocol_version.as_deref(), Some("2025-06-18"));
    assert_eq!(stored.server_description.as_deref(), Some("GitHub"));
    assert_eq!(stored.config, config());
    assert_eq!(
        extension::find_integration(&connection, "github")
            .unwrap()
            .map(|i| i.extension_id),
        Some(github.id)
    );

    assert!(
        matches!(
            list_catalog(&h, &github, 2, Vec::new()),
            Err(StoreError::InvalidTransition { .. })
        ),
        "a catalog version is never reused"
    );
    assert_eq!(
        extension::tools(&connection, github.id, true)
            .unwrap()
            .len(),
        1,
        "the refused listing changed nothing"
    );
}

// Two available tools never share a local name, across integrations; a tool of
// a catalog names its own integration.
#[test]
fn available_tools_never_share_a_local_name() {
    let h = Harness::new();
    let a = integration(&h, "github");
    let b = integration(&h, "git-hub");
    list_catalog(&h, &a, 1, vec![tool(a.id, "github", "get_issue")]).unwrap();
    let mut clash = tool(b.id, "git-hub", "get_issue");
    clash.local_name = "mcp.github.get_issue".into();
    assert!(matches!(
        list_catalog(&h, &b, 1, vec![clash]),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(
        list_catalog(&h, &b, 1, vec![tool(a.id, "github", "x")]).is_err(),
        "a catalog lists only its own integration's tools"
    );
}

// A selection is kept per agent and task, moves its `last_used_at` when used
// again and keeps its `selected_at`, reads back least recently used first, and
// can be dropped.
#[test]
fn selections_are_kept_least_recently_used_first() {
    let h = Harness::new();
    let b = h.bootstrap();
    let github = integration(&h, "github");
    let base = h.now();
    // A selection commits with the operation that made it; any event carries
    // it here, since what is under test is the row.
    let select = |name: &str, at: u64| {
        let when = base.saturating_add(Duration::from_secs(at));
        commit(
            &h,
            StreamRef::task(b.task_id),
            DomainEvent::SkillActivated(SkillActivated {
                extension_id: github.id,
                identity: github.identity.clone(),
                agent_id: b.agent_id,
                task_id: b.task_id,
            }),
            vec![StateMutation::RecordIntegrationSelection(Box::new(
                IntegrationSelection {
                    agent_id: b.agent_id,
                    task_id: b.task_id,
                    extension_id: github.id,
                    local_name: name.into(),
                    selected_at: when,
                    last_used_at: when,
                },
            ))],
        )
        .unwrap();
    };
    select("mcp.github.get_issue", 1);
    select("mcp.github.create_issue", 2);
    select("mcp.github.get_issue", 3);

    let connection = h.db.reader().unwrap();
    let held = extension::selections(&connection, b.agent_id, b.task_id).unwrap();
    let names: Vec<&str> = held.iter().map(|s| s.local_name.as_str()).collect();
    assert_eq!(names, ["mcp.github.create_issue", "mcp.github.get_issue"]);
    assert_eq!(
        held[1].selected_at,
        base.saturating_add(Duration::from_secs(1))
    );
    assert_eq!(
        held[1].last_used_at,
        base.saturating_add(Duration::from_secs(3))
    );

    commit(
        &h,
        StreamRef::task(b.task_id),
        DomainEvent::SkillActivated(SkillActivated {
            extension_id: github.id,
            identity: github.identity.clone(),
            agent_id: b.agent_id,
            task_id: b.task_id,
        }),
        vec![StateMutation::DropIntegrationSelection {
            agent_id: b.agent_id,
            task_id: b.task_id,
            local_name: "mcp.github.create_issue".into(),
        }],
    )
    .unwrap();
    assert_eq!(
        extension::selections(&connection, b.agent_id, b.task_id)
            .unwrap()
            .len(),
        1
    );
}

// A skill is activated once per task, at the digest activated; each file loaded
// is a row of its own, also once.
#[test]
fn a_skill_is_activated_once_and_each_file_loaded_once() {
    let h = Harness::new();
    let b = h.bootstrap();
    let skill = found(
        &h,
        ExtensionClass::DeclarativeSkill,
        "release-review",
        ExtensionSource::User,
        None,
    );
    install(&h, &skill).unwrap();
    let activate = |reference: Option<&str>| {
        let activation = SkillActivation {
            agent_id: b.agent_id,
            task_id: b.task_id,
            extension_id: skill.id,
            digest: skill.identity.digest.clone(),
            reference: reference.map(str::to_owned),
            activated_at: h.now(),
        };
        let payload = match reference {
            None => DomainEvent::SkillActivated(SkillActivated {
                extension_id: skill.id,
                identity: skill.identity.clone(),
                agent_id: b.agent_id,
                task_id: b.task_id,
            }),
            Some(path) => DomainEvent::SkillReferenceLoaded(SkillReferenceLoaded {
                extension_id: skill.id,
                identity: skill.identity.clone(),
                agent_id: b.agent_id,
                task_id: b.task_id,
                path: path.into(),
            }),
        };
        commit(
            &h,
            StreamRef::agent(b.agent_id),
            payload,
            vec![StateMutation::InsertSkillActivation(Box::new(activation))],
        )
    };
    activate(None).unwrap();
    activate(Some("references/checklist.md")).unwrap();
    assert!(matches!(
        activate(None),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(matches!(
        activate(Some("references/checklist.md")),
        Err(StoreError::AlreadyExists { .. })
    ));
    let connection = h.db.reader().unwrap();
    let held = extension::activations(&connection, b.agent_id, b.task_id).unwrap();
    assert_eq!(held.len(), 2);
    assert_eq!(held[0].reference, None);
    assert_eq!(held[0].digest, skill.identity.digest);
    assert_eq!(
        held[1].reference.as_deref(),
        Some("references/checklist.md")
    );
}

// A binding names where its material is read from, in order, and never the
// material; its name is unique; revoked, it is kept.
#[test]
fn a_credential_binding_names_its_sources_and_is_kept_when_revoked() {
    let h = Harness::new();
    let b = h.bootstrap();
    let binding = CredentialBinding {
        destinations: Vec::new(),
        reveal: false,
        injection: None,
        id: h.world.next_id(),
        name: "github".into(),
        credential_type: CredentialType::ApiKey,
        provider_or_integration: "github".into(),
        principal_id: b.principal_id,
        storage_ref: vec![
            CredentialSource::Keyring {
                service: "oath".into(),
                account: "github".into(),
            },
            CredentialSource::Environment {
                variable: "GITHUB_TOKEN".into(),
            },
        ],
        policy_tags: Vec::new(),
        status: CredentialStatus::Active,
    };
    let record = |binding: &CredentialBinding| {
        commit(
            &h,
            StreamRef::system(),
            DomainEvent::CredentialBindingRecorded(CredentialBindingRecorded {
                binding: binding.clone(),
            }),
            vec![StateMutation::RecordCredentialBinding(Box::new(
                binding.clone(),
            ))],
        )
    };
    record(&binding).unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        credential::find(&connection, "github").unwrap().as_ref(),
        Some(&binding)
    );

    let mut other = binding.clone();
    other.id = h.world.next_id::<CredentialBindingId>();
    assert!(
        matches!(record(&other), Err(StoreError::AlreadyExists { .. })),
        "a name is one binding's"
    );

    commit(
        &h,
        StreamRef::system(),
        DomainEvent::CredentialBindingRevoked(CredentialBindingRevoked {
            binding_id: binding.id,
            name: binding.name.clone(),
        }),
        vec![StateMutation::RevokeCredentialBinding(binding.id)],
    )
    .unwrap();
    let kept = credential::list(&connection).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].status, CredentialStatus::Revoked);
}

// An approval an executable skill raised names it.
#[test]
fn an_approval_names_the_extension_that_raised_it() {
    let h = Harness::new();
    let b = h.bootstrap();
    let skill = found(
        &h,
        ExtensionClass::ExecutableSkill,
        "release-audit",
        ExtensionSource::User,
        None,
    );
    install(&h, &skill).unwrap();
    let request = ApprovalRequest {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        requesting_agent_id: b.agent_id,
        task_id: b.task_id,
        operation_id: None,
        capability: "filesystem.write".parse::<Capability>().unwrap(),
        resource_scope: ResourceScope::integration(skill.id),
        reason: "the skill asks to write".into(),
        risk: ApprovalRisk::Medium,
        status: ApprovalStatus::Pending,
        created_at: h.now(),
        expires_at: None,
        resolved_at: None,
        resolution: None,
        resolved_by: None,
        extension_id: Some(skill.id),
        resolved_via: None,
        taint: None,
        change: None,
    };
    commit(
        &h,
        StreamRef::task(b.task_id),
        DomainEvent::ApprovalRequested(ApprovalRequested::from(&request)),
        vec![StateMutation::InsertApprovalRequest(Box::new(
            request.clone(),
        ))],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    let stored = approval::get(&connection, request.id).unwrap().unwrap();
    assert_eq!(stored, request);
}

// A grant held by an integration session or a skill invocation is stored and
// read back with its subject whole.
#[test]
fn a_grant_for_an_integration_session_or_a_skill_invocation_round_trips() {
    use oath_core::capability::{
        CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
        GrantStatus, GrantSubject,
    };
    use oath_core::event::CapabilityGrantIssued;
    use oath_store::repository::grant;
    let h = Harness::new();
    let b = h.bootstrap();
    let integration = integration(&h, "github");
    for subject in [
        GrantSubject::IntegrationSession {
            integration_id: integration.id,
            session_id: b.session_id,
        },
        GrantSubject::SkillInvocation(h.world.next_id()),
    ] {
        let issued = CapabilityGrant {
            id: h.world.next_id(),
            principal_id: b.principal_id,
            subject,
            capability: "secrets.use".parse::<Capability>().unwrap(),
            resource_scope: ResourceScope::integration(integration.id),
            constraints: GrantConstraints::default(),
            issued_by: GrantIssuer::Policy {
                rule_id: h.world.next_id(),
            },
            reason: "a test fixture".into(),
            parent_grant_id: None,
            lifetime: GrantLifetime::Session,
            delegation_policy: DelegationPolicy::default(),
            created_at: h.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        };
        commit(
            &h,
            StreamRef::capability(issued.id),
            DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&issued)),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                issued.clone(),
            ))],
        )
        .unwrap();
        let connection = h.db.reader().unwrap();
        assert_eq!(grant::get(&connection, issued.id).unwrap().unwrap(), issued);
        assert_eq!(
            grant::list_active_for_subject(&connection, subject).unwrap(),
            [issued]
        );
    }
}

// A runtime plugin and an editor's server are stored with what makes them so, a
// plugin's installed identity and an editor's session, and read back whole.
#[test]
fn a_plugin_and_an_editors_server_round_trip() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut plugin = found(
        &h,
        ExtensionClass::RuntimePlugin,
        "otel",
        ExtensionSource::User,
        None,
    );
    plugin.installed_identity = Some(plugin.identity.clone());
    install(&h, &plugin).unwrap();
    let mut editor = found(
        &h,
        ExtensionClass::ExternalIntegration,
        "fs",
        ExtensionSource::Editor,
        None,
    );
    editor.session_id = Some(b.session_id);
    install(&h, &editor).unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        extension::get(&connection, plugin.id).unwrap(),
        Some(plugin)
    );
    assert_eq!(
        extension::get(&connection, editor.id).unwrap(),
        Some(editor)
    );
}

// A plugin's run is recorded as it starts and changes, a stopped one changes no
// more, and a plugin has at most one live run.
#[test]
fn a_plugins_run_is_recorded_and_a_stopped_one_changes_no_more() {
    use oath_core::event::{
        ExtensionPluginHealthChanged, ExtensionPluginStarted, ExtensionPluginStopped,
    };
    use oath_core::plugin::{
        AgreedInterface, PluginInstance, PluginInstanceStatus, PluginInterface,
    };
    use oath_store::repository::plugin;
    let h = Harness::new();
    h.bootstrap();
    let mut extension = found(
        &h,
        ExtensionClass::RuntimePlugin,
        "otel",
        ExtensionSource::User,
        None,
    );
    extension.installed_identity = Some(extension.identity.clone());
    install(&h, &extension).unwrap();
    let mut run = PluginInstance {
        id: h.world.next_id(),
        extension_id: extension.id,
        identity: extension.identity.clone(),
        interfaces: Vec::new(),
        status: PluginInstanceStatus::Starting,
        process_id: None,
        started_at: h.now(),
        ended_at: None,
        failure: None,
    };
    let record = |run: &PluginInstance, payload: DomainEvent| {
        commit(
            &h,
            StreamRef::extension(run.extension_id),
            payload,
            vec![StateMutation::RecordPluginInstance(Box::new(run.clone()))],
        )
    };
    record(
        &run,
        DomainEvent::ExtensionPluginStarted(ExtensionPluginStarted {
            instance_id: run.id,
            extension_id: run.extension_id,
            identity: run.identity.clone(),
        }),
    )
    .unwrap();
    run.status = PluginInstanceStatus::Running;
    run.interfaces = vec![AgreedInterface {
        interface: PluginInterface::TelemetryExporter,
        version: 1,
    }];
    record(
        &run,
        DomainEvent::ExtensionPluginHealthChanged(ExtensionPluginHealthChanged {
            instance_id: run.id,
            status: run.status,
            interfaces: run.interfaces.clone(),
            reason: "agreed".into(),
        }),
    )
    .unwrap();
    assert_eq!(
        plugin::live_for(&h.db.reader().unwrap(), extension.id).unwrap(),
        Some(run.clone())
    );

    // A second live run of the plugin is refused.
    let mut second = run.clone();
    second.id = h.world.next_id();
    assert!(
        record(
            &second,
            DomainEvent::ExtensionPluginStarted(ExtensionPluginStarted {
                instance_id: second.id,
                extension_id: second.extension_id,
                identity: second.identity.clone(),
            }),
        )
        .is_err()
    );

    run.status = PluginInstanceStatus::Stopped;
    run.ended_at = Some(h.now());
    let stopped = || {
        DomainEvent::ExtensionPluginStopped(ExtensionPluginStopped {
            instance_id: run.id,
            reason: "disabled".into(),
        })
    };
    record(&run, stopped()).unwrap();
    assert_eq!(
        plugin::live_for(&h.db.reader().unwrap(), extension.id).unwrap(),
        None
    );
    let mut revived = run.clone();
    revived.status = PluginInstanceStatus::Running;
    revived.ended_at = None;
    assert!(
        matches!(
            record(&revived, stopped()),
            Err(StoreError::InvalidTransition { .. })
        ),
        "a stopped run changes no more"
    );
    assert_eq!(
        plugin::get(&h.db.reader().unwrap(), run.id).unwrap(),
        Some(run)
    );
}

// A plugin's run holds `history.read` over its trace at a visibility; the grant
// round-trips, and the scope covers less, never more, and never another
// plugin's.
#[test]
fn a_plugins_trace_grant_round_trips_and_covers_no_more_than_it_names() {
    use oath_core::capability::{
        CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
        GrantStatus, GrantSubject,
    };
    use oath_core::event::CapabilityGrantIssued;
    use oath_core::plugin::ExportVisibility;
    use oath_store::repository::grant;
    let h = Harness::new();
    let b = h.bootstrap();
    let plugin_id: ExtensionId = h.world.next_id();
    let scope = |visibility| ResourceScope::Trace {
        plugin_id,
        visibility,
    };
    let subject = GrantSubject::PluginInstance(h.world.next_id());
    let issued = CapabilityGrant {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        subject,
        capability: "history.read".parse::<Capability>().unwrap(),
        resource_scope: scope(ExportVisibility::Metadata),
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: h.world.next_id(),
        },
        reason: "the plugin's trace".into(),
        parent_grant_id: None,
        lifetime: GrantLifetime::PersistentPolicyDerived,
        delegation_policy: DelegationPolicy::default(),
        created_at: h.now(),
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    };
    commit(
        &h,
        StreamRef::capability(issued.id),
        DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&issued)),
        vec![StateMutation::InsertCapabilityGrant(Box::new(
            issued.clone(),
        ))],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(grant::get(&connection, issued.id).unwrap().unwrap(), issued);
    assert_eq!(
        grant::list_active_for_subject(&connection, subject).unwrap(),
        [issued]
    );
    assert!(scope(ExportVisibility::Safe).contains(&scope(ExportVisibility::Metadata)));
    assert!(!scope(ExportVisibility::Metadata).contains(&scope(ExportVisibility::Safe)));
    assert!(
        !scope(ExportVisibility::Safe).contains(&ResourceScope::Trace {
            plugin_id: h.world.next_id(),
            visibility: ExportVisibility::Metadata,
        }),
        "another plugin's trace"
    );
}

// ── Remote agents ─────────────────────────────────

fn remote_config() -> oath_core::remote_agent::RemoteAgentConfig {
    oath_core::remote_agent::RemoteAgentConfig {
        card_url: "https://agent.example/.well-known/agent-card.json".into(),
        credential: Some("reviewer".into()),
        header: None,
        description: None,
        data: None,
    }
}

fn remote_card(h: &Harness, digest: u8) -> oath_core::remote_agent::RemoteAgentCard {
    let artifact = h
        .artifacts
        .put(
            b"{\"name\":\"Reviewer\"}",
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "application/json",
            ),
        )
        .unwrap()
        .id;
    oath_core::remote_agent::RemoteAgentCard {
        artifact_id: artifact,
        digest: hash(digest),
        name: "Reviewer".into(),
        version: "2.1.0".into(),
        description: "Reviews a change".into(),
        endpoint: "https://agent.example/a2a".into(),
        tenant: Some("acme".into()),
        protocol_version: "1.0".into(),
        streaming: true,
        fetched_at: h.now(),
    }
}

/// A person's remote agent, recorded with its configuration and no card.
fn remote_agent(h: &Harness, name: &str) -> Extension {
    let extension = found(
        h,
        ExtensionClass::ExternalIntegration,
        name,
        ExtensionSource::User,
        None,
    );
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            source: extension.source,
            cause: InstallCause::Discovered,
        }),
        vec![
            StateMutation::RecordExtension(Box::new(extension.clone())),
            StateMutation::RecordRemoteAgent(Box::new(oath_core::remote_agent::RemoteAgent {
                extension_id: extension.id,
                name: name.into(),
                config: remote_config(),
                card: None,
                card_version: 0,
            })),
        ],
    )
    .unwrap();
    extension
}

fn record_card(
    h: &Harness,
    extension: &Extension,
    card: oath_core::remote_agent::RemoteAgentCard,
    version: u64,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::IntegrationCardRecorded(oath_core::event::IntegrationCardRecorded {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            card: card.clone(),
            card_version: version,
        }),
        vec![StateMutation::RecordRemoteAgent(Box::new(
            oath_core::remote_agent::RemoteAgent {
                extension_id: extension.id,
                name: extension.identity.name.clone(),
                config: remote_config(),
                card: Some(card),
                card_version: version,
            },
        ))],
    )
}

// A remote agent is an integration whose protocol is A2A, read back whole with
// its card, and never read as an MCP server, nor an MCP server as a remote
// agent.
#[test]
fn a_remote_agent_and_its_card_read_back_whole_and_apart_from_mcp() {
    let h = Harness::new();
    let reviewer = remote_agent(&h, "reviewer");
    let github = integration(&h, "github");
    let card = remote_card(&h, 4);
    record_card(&h, &reviewer, card.clone(), 1).unwrap();

    let connection = h.db.reader().unwrap();
    let stored = extension::get_remote_agent(&connection, reviewer.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.card, Some(card));
    assert_eq!(stored.card_version, 1);
    assert_eq!(stored.config, remote_config());
    assert_eq!(
        extension::get_integration(&connection, reviewer.id).unwrap(),
        None
    );
    assert_eq!(
        extension::find_integration(&connection, "reviewer").unwrap(),
        None
    );
    assert_eq!(
        extension::get_remote_agent(&connection, github.id).unwrap(),
        None
    );
    assert_eq!(
        extension::remote_agents(&connection)
            .unwrap()
            .iter()
            .map(|a| a.extension_id)
            .collect::<Vec<_>>(),
        [reviewer.id]
    );
}

// A remote agent has no tools; it is given a task.
#[test]
fn a_remote_agent_is_refused_a_catalog() {
    let h = Harness::new();
    let reviewer = remote_agent(&h, "reviewer");
    let refused = list_catalog(
        &h,
        &reviewer,
        1,
        vec![tool(reviewer.id, "reviewer", "review")],
    );
    assert!(refused.is_err(), "{refused:?}");
}

// An enabled remote agent keeps the digest a person enabled, whatever its
// source, as the store itself checks.
#[test]
fn an_enabled_remote_agent_keeps_the_digest_a_person_enabled() {
    let h = Harness::new();
    let mut reviewer = remote_agent(&h, "reviewer");
    reviewer.status = ExtensionStatus::Enabled;
    let enable = |record: &Extension| {
        commit(
            &h,
            StreamRef::extension(record.id),
            DomainEvent::ExtensionEnabled(ExtensionEnabled {
                extension_id: record.id,
                identity: record.identity.clone(),
                enabled_by: oath_core::principal::LOCAL_USER,
                reach: None,
            }),
            vec![StateMutation::RecordExtension(Box::new(record.clone()))],
        )
    };
    assert!(enable(&reviewer).is_err(), "enabled with no digest");
    reviewer.enabled_digest = Some(hash(4));
    enable(&reviewer).unwrap();
}

// A configuration that turns an MCP server into a remote agent leaves none of
// its tools offered, and the reverse leaves no card.
#[test]
fn a_change_of_protocol_leaves_nothing_of_the_other() {
    let h = Harness::new();
    let github = integration(&h, "github");
    list_catalog(&h, &github, 1, vec![tool(github.id, "github", "get_issue")]).unwrap();
    commit(
        &h,
        StreamRef::extension(github.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: github.id,
            identity: github.identity.clone(),
            source: github.source,
            cause: InstallCause::Discovered,
        }),
        vec![StateMutation::RecordRemoteAgent(Box::new(
            oath_core::remote_agent::RemoteAgent {
                extension_id: github.id,
                name: "github".into(),
                config: remote_config(),
                card: None,
                card_version: 0,
            },
        ))],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert!(
        extension::tools(&connection, github.id, true)
            .unwrap()
            .is_empty()
    );
    assert!(
        extension::get_remote_agent(&connection, github.id)
            .unwrap()
            .is_some()
    );
    drop(connection);

    let card = remote_card(&h, 5);
    record_card(&h, &github, card, 1).unwrap();
    commit(
        &h,
        StreamRef::extension(github.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: github.id,
            identity: github.identity.clone(),
            source: github.source,
            cause: InstallCause::Discovered,
        }),
        vec![StateMutation::RecordIntegration(Box::new(Integration {
            extension_id: github.id,
            name: "github".into(),
            config: config(),
            catalog_version: 0,
            protocol_version: None,
            server_description: None,
            program: Vec::new(),
        }))],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        extension::get_remote_agent(&connection, github.id).unwrap(),
        None
    );
    let mcp = extension::get_integration(&connection, github.id)
        .unwrap()
        .unwrap();
    assert_eq!(mcp.catalog_version, 0, "the card count is not a catalog's");
}

/// A remote task delegated to `agent` by the bootstrap's root agent: its
/// local task, the operation that sends it, and the record, as one commit
/// each, before anything is sent.
fn delegated(h: &Harness, b: Bootstrap, agent: &Extension) -> oath_core::remote_agent::RemoteTask {
    let task = oath_core::task::Task {
        forked_from_task_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        parent_task_id: Some(b.task_id),
        assigned_agent_id: None,
        objective: "review the parser change".into(),
        deliverable: None,
        success_criteria: Vec::new(),
        initial_constraints: Vec::new(),
        context_spec: oath_core::task::ContextSpec::default(),
        capability_request: Vec::new(),
        workspace_spec: oath_core::task::WorkspaceSpec::default(),
        budget_id: None,
        result_schema: None,
        contract_version: 1,
        created_at: h.now(),
        amended_at: None,
        continues_task_id: None,
    };
    let operation = oath_core::operation::Operation {
        id: h.world.next_id(),
        kind: "agents.delegate_remote".into(),
        principal_id: b.principal_id,
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        status: oath_core::operation::OperationStatus::Requested,
        idempotency_key: None,
        recovery_strategy: oath_core::operation::RecoveryStrategy::NonIdempotentAmbiguous,
        input_ref: None,
        output_ref: None,
        requested_at: h.now(),
        started_at: None,
        finished_at: None,
        error: None,
        dispatched_at: None,
        resolution: None,
        resolved_by: None,
        resolved_at: None,
    };
    commit(
        h,
        StreamRef::operation(operation.id),
        DomainEvent::OperationStarted(oath_core::event::OperationStarted {
            operation_id: operation.id,
            kind: operation.kind.clone(),
            recovery_strategy: operation.recovery_strategy,
        }),
        vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
    )
    .unwrap();
    let remote = oath_core::remote_agent::RemoteTask {
        id: h.world.next_id(),
        integration_id: agent.id,
        task_id: task.id,
        operation_id: operation.id,
        requested_by_agent_id: b.agent_id,
        session_id: b.session_id,
        remote_id: None,
        context_id: None,
        state: None,
        ending: None,
        created_at: h.now(),
        updated_at: h.now(),
        ended_at: None,
    };
    commit(
        h,
        StreamRef::task(task.id),
        DomainEvent::RemoteTaskCreated(oath_core::event::RemoteTaskCreated {
            remote_task: remote.clone(),
        }),
        vec![
            StateMutation::InsertTask(Box::new(task)),
            StateMutation::InsertRemoteTask(Box::new(remote.clone())),
        ],
    )
    .unwrap();
    remote
}

fn update_remote(
    h: &Harness,
    remote: &oath_core::remote_agent::RemoteTask,
    state: oath_core::remote_agent::RemoteTaskState,
    remote_id: Option<&str>,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::task(remote.task_id),
        DomainEvent::RemoteTaskUpdated(oath_core::event::RemoteTaskUpdated {
            remote_task_id: remote.id,
            state,
            remote_id: remote_id.map(str::to_owned),
            context_id: None,
        }),
        vec![StateMutation::UpdateRemoteTask {
            remote_task_id: remote.id,
            state,
            remote_id: remote_id.map(str::to_owned),
            context_id: None,
        }],
    )
}

fn end_remote(
    h: &Harness,
    remote: &oath_core::remote_agent::RemoteTask,
    ending: oath_core::remote_agent::RemoteTaskEnding,
    state: Option<oath_core::remote_agent::RemoteTaskState>,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::task(remote.task_id),
        DomainEvent::RemoteTaskEnded(oath_core::event::RemoteTaskEnded {
            remote_task_id: remote.id,
            ending,
            state,
            artifacts: Vec::new(),
            remote_id: None,
            context_id: None,
        }),
        vec![StateMutation::EndRemoteTask {
            remote_task_id: remote.id,
            ending,
            state,
            named: None,
        }],
    )
}

// A remote task is recorded before its send, named by the remote agent with the
// answer and never renamed, followed while it is open, and changes no more once
// it has ended.
#[test]
fn a_remote_task_is_recorded_before_its_send_and_changes_no_more_once_ended() {
    use oath_core::remote_agent::{RemoteTaskEnding as E, RemoteTaskState as S};
    use oath_store::repository::remote_task;
    let h = Harness::new();
    let b = h.bootstrap();
    let reviewer = remote_agent(&h, "reviewer");
    let remote = delegated(&h, b, &reviewer);
    let reader = h.db.reader().unwrap();
    assert_eq!(
        remote_task::get(&reader, remote.id).unwrap(),
        Some(remote.clone())
    );
    assert_eq!(
        remote_task::for_task(&reader, remote.task_id).unwrap(),
        Some(remote.clone())
    );
    assert_eq!(
        remote_task::for_operation(&reader, remote.operation_id).unwrap(),
        Some(remote.clone())
    );
    assert_eq!(remote_task::unended(&reader).unwrap(), vec![remote.clone()]);
    assert!(!remote.is_open(), "sent, and not yet answered");
    drop(reader);

    update_remote(&h, &remote, S::Submitted, Some("task-1")).unwrap();
    update_remote(&h, &remote, S::Working, None).unwrap();
    assert!(
        matches!(
            update_remote(&h, &remote, S::Working, Some("task-2")),
            Err(StoreError::InvalidTransition { .. })
        ),
        "the remote agent's identity for a task never changes"
    );
    let reader = h.db.reader().unwrap();
    let followed = remote_task::get(&reader, remote.id).unwrap().unwrap();
    assert_eq!(followed.remote_id.as_deref(), Some("task-1"));
    assert_eq!(followed.state, Some(S::Working));
    assert!(followed.is_open());
    assert_eq!(
        remote_task::for_session(&reader, b.session_id).unwrap(),
        vec![followed]
    );
    drop(reader);

    assert!(
        matches!(
            end_remote(&h, &remote, E::Finished, Some(S::Working)),
            Err(StoreError::Domain(_))
        ),
        "finished in a state that does not end it"
    );
    end_remote(&h, &remote, E::Finished, Some(S::Completed)).unwrap();
    assert!(matches!(
        update_remote(&h, &remote, S::Working, None),
        Err(StoreError::InvalidTransition { .. })
    ));
    assert!(matches!(
        end_remote(&h, &remote, E::Cancelled, None),
        Err(StoreError::InvalidTransition { .. })
    ));
    let reader = h.db.reader().unwrap();
    let ended = remote_task::get(&reader, remote.id).unwrap().unwrap();
    assert_eq!(ended.ending, Some(E::Finished));
    assert_eq!(ended.state, Some(S::Completed));
    assert!(ended.ended_at.is_some() && !ended.is_open());
    assert!(remote_task::unended(&reader).unwrap().is_empty());
}

// A send whose answer was lost never learned the remote agent's identity, so it
// ends `UNKNOWN` with none, and the table holds the same rule as the domain
// whoever writes it.
#[test]
fn a_lost_send_ends_with_no_remote_identity_and_the_table_refuses_one() {
    use oath_core::remote_agent::{RemoteTaskEnding as E, RemoteTaskState as S};
    use oath_store::repository::remote_task;
    let h = Harness::new();
    let b = h.bootstrap();
    let reviewer = remote_agent(&h, "reviewer");
    let lost = delegated(&h, b, &reviewer);
    end_remote(&h, &lost, E::Unknown, None).unwrap();
    let taken = delegated(&h, b, &reviewer);
    update_remote(&h, &taken, S::Working, Some("task-9")).unwrap();
    assert!(
        matches!(
            end_remote(&h, &taken, E::NotTaken, None),
            Err(StoreError::Domain(_))
        ),
        "a task the remote agent took was taken"
    );
    let reader = h.db.reader().unwrap();
    let ended = remote_task::get(&reader, lost.id).unwrap().unwrap();
    assert_eq!((ended.remote_id, ended.state), (None, None));
    drop(reader);

    // Past the domain: the table's own checks.
    let writer = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    for sql in [
        "UPDATE remote_tasks SET remote_id = 'x', state = 'WORKING' WHERE id = ?1",
        "UPDATE remote_tasks SET ending = NULL WHERE id = ?1",
        "UPDATE remote_tasks SET remote_id = NULL WHERE id = ?2",
        "UPDATE remote_tasks SET context_id = 'c', remote_id = NULL, state = NULL WHERE id = ?2",
    ] {
        assert!(
            writer
                .execute(sql, [lost.id.to_string(), taken.id.to_string()])
                .is_err(),
            "{sql}"
        );
    }
}

// A remote task's result names it in place of a child and carries a remote
// agent's assertion and nothing above it; its question to the agent that
// delegated it is a message with the remote task at one end.
#[test]
fn a_remote_tasks_result_and_question_name_it_in_place_of_a_child() {
    use oath_core::agent::{
        AgentMessage, AgentResult, AgentResultStatus, MessagePriority, MessageType,
    };
    use oath_store::repository::{agent, agent_message};
    let h = Harness::new();
    let b = h.bootstrap();
    let reviewer = remote_agent(&h, "reviewer");
    let remote = delegated(&h, b, &reviewer);
    update_remote(
        &h,
        &remote,
        oath_core::remote_agent::RemoteTaskState::InputRequired,
        Some("task-1"),
    )
    .unwrap();

    let question = AgentMessage {
        id: h.world.next_id(),
        from_agent_id: None,
        to_agent_id: Some(b.agent_id),
        remote_task_id: Some(remote.id),
        program_task_id: None,
        task_id: remote.task_id,
        r#type: MessageType::Question,
        body: "which branch?".into(),
        references: Vec::new(),
        in_reply_to: None,
        priority: MessagePriority::High,
        read_at: None,
        created_at: h.now(),
    };
    commit(
        &h,
        StreamRef::agent(b.agent_id),
        DomainEvent::RemoteTaskMessageReceived(oath_core::event::RemoteTaskMessageReceived {
            message_id: question.id,
            remote_task_id: remote.id,
            to_agent_id: b.agent_id,
            task_id: remote.task_id,
            r#type: question.r#type,
            body: question.body.clone(),
        }),
        vec![StateMutation::InsertAgentMessage(Box::new(
            question.clone(),
        ))],
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        agent_message::unread_for(&reader, b.agent_id).unwrap(),
        vec![question.clone()]
    );
    assert_eq!(
        agent_message::with_remote_task(&reader, remote.id).unwrap(),
        vec![question]
    );
    drop(reader);

    let stored = h
        .artifacts
        .put(
            b"{\"summary\":\"looks right\"}",
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Report,
                "application/json",
            ),
        )
        .unwrap()
        .id;
    let mut result = AgentResult {
        id: h.world.next_id(),
        agent_id: None,
        remote_task_id: Some(remote.id),
        program_task_id: None,
        authority: AgentResult::CHILD_AUTHORITY,
        task_id: remote.task_id,
        status: AgentResultStatus::Completed,
        summary: "looks right".into(),
        findings: Vec::new(),
        evidence: Vec::new(),
        artifacts: Vec::new(),
        changesets: Vec::new(),
        unresolved: Vec::new(),
        memory_proposals: Vec::new(),
        usage: oath_core::agent::AgentUsage::default(),
        artifact_id: stored,
        created_at: h.now(),
    };
    let record = |result: &AgentResult| {
        commit(
            &h,
            StreamRef::task(remote.task_id),
            DomainEvent::AgentResultRecorded(oath_core::event::AgentResultRecorded {
                result_id: result.id,
                agent_id: None,
                remote_task_id: Some(remote.id),
                program_task_id: None,
                task_id: remote.task_id,
                status: result.status,
                artifact_id: stored,
            }),
            vec![StateMutation::InsertAgentResult(Box::new(result.clone()))],
        )
    };
    assert!(
        matches!(record(&result), Err(StoreError::Domain(_))),
        "a remote agent's result is never a child's inference"
    );
    result.authority = AgentResult::REMOTE_AUTHORITY;
    record(&result).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        agent::result_for_remote_task(&reader, remote.id).unwrap(),
        Some(result.clone())
    );
    assert_eq!(agent::get_result(&reader, result.id).unwrap(), Some(result));
    drop(reader);

    // The table refuses a result with both a child and a remote task, and a
    // remote task's result claiming a child's authority.
    let writer = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    for sql in [
        "UPDATE agent_results SET agent_id = ?1",
        "UPDATE agent_results SET authority = 'SUBAGENT_INFERENCE'",
        "UPDATE agent_results SET authority = 'USER_EXPLICIT'",
    ] {
        let outcome = if sql.contains("?1") {
            writer.execute(sql, [b.agent_id.to_string()])
        } else {
            writer.execute(sql, [])
        };
        assert!(outcome.is_err(), "{sql}");
    }
}

// A binding for processes, recorded `process:<name>`, is stored with the
// destinations its stand-in may be swapped at, or that it may be revealed, and
// read back whole; one that declares neither, both, or declares either for
// another target is refused by the domain before the store, event and all.
#[test]
fn a_binding_for_processes_round_trips_and_one_that_does_not_hold_together_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let binding = CredentialBinding {
        id: h.world.next_id(),
        name: "gh-token".into(),
        credential_type: CredentialType::ApiKey,
        provider_or_integration: oath_core::process::process_binding_target("gh-token"),
        principal_id: b.principal_id,
        storage_ref: vec![CredentialSource::Environment {
            variable: "GH_TOKEN".into(),
        }],
        policy_tags: Vec::new(),
        status: CredentialStatus::Active,
        destinations: vec![
            "api.github.com:443".parse().unwrap(),
            "*.github.com:443".parse().unwrap(),
        ],
        reveal: false,
        injection: Some(CredentialInjection::Bearer),
    };
    let record = |binding: &CredentialBinding| {
        commit(
            &h,
            StreamRef::system(),
            DomainEvent::CredentialBindingRecorded(CredentialBindingRecorded {
                binding: binding.clone(),
            }),
            vec![StateMutation::RecordCredentialBinding(Box::new(
                binding.clone(),
            ))],
        )
    };
    record(&binding).unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        credential::find(&connection, "gh-token").unwrap().as_ref(),
        Some(&binding)
    );

    // Each form its stand-in's credential takes in a request, read back as
    // recorded.
    for (n, injection) in [
        CredentialInjection::Basic {
            username: "ci-bot".into(),
        },
        CredentialInjection::Header {
            name: "X-Api-Key".into(),
        },
    ]
    .into_iter()
    .enumerate()
    {
        let mut formed = binding.clone();
        formed.id = h.world.next_id();
        formed.name = format!("formed-{n}");
        formed.provider_or_integration = oath_core::process::process_binding_target(&formed.name);
        formed.injection = Some(injection);
        record(&formed).unwrap();
        assert_eq!(
            credential::get(&connection, formed.id).unwrap().as_ref(),
            Some(&formed)
        );
    }

    let mut revealed = binding.clone();
    revealed.id = h.world.next_id();
    revealed.name = "signing".into();
    revealed.provider_or_integration = oath_core::process::process_binding_target("signing");
    revealed.destinations.clear();
    revealed.reveal = true;
    revealed.injection = None;
    record(&revealed).unwrap();
    assert!(
        credential::find(&connection, "signing")
            .unwrap()
            .unwrap()
            .reveal
    );

    let mut refused = Vec::new();
    let mut both = revealed.clone();
    both.destinations = binding.destinations.clone();
    refused.push(both);
    let mut neither = revealed.clone();
    neither.reveal = false;
    refused.push(neither);
    let mut integration = binding.clone();
    integration.provider_or_integration = "github".into();
    refused.push(integration);
    // A stand-in's binding with no form, a revealed one with a form, and a
    // form that cannot be written as it says.
    let mut formless = binding.clone();
    formless.injection = None;
    refused.push(formless);
    let mut revealed_formed = revealed.clone();
    revealed_formed.injection = Some(CredentialInjection::Bearer);
    refused.push(revealed_formed);
    let mut framing = binding.clone();
    framing.injection = Some(CredentialInjection::Header {
        name: "Content-Length".into(),
    });
    refused.push(framing);
    for (n, mut bad) in refused.into_iter().enumerate() {
        bad.id = h.world.next_id();
        bad.name = format!("bad-{n}");
        assert!(
            matches!(record(&bad), Err(StoreError::Domain(_))),
            "{bad:?}"
        );
        assert!(credential::find(&connection, &bad.name).unwrap().is_none());
    }
}

// A grant held by a process, over a network or a credential scope, is stored
// and read back whole, and its scope covers no more than it names.
#[test]
fn a_process_grant_over_a_network_or_credential_scope_round_trips() {
    use oath_core::capability::{
        CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
        GrantStatus, GrantSubject,
    };
    use oath_core::event::CapabilityGrantIssued;
    use oath_store::repository::grant;
    let h = Harness::new();
    let b = h.bootstrap();
    let subject = GrantSubject::Process(h.world.next_id());
    let network = ResourceScope::Network {
        destinations: vec!["*.crates.io:443".parse().unwrap()],
    };
    let credential = ResourceScope::Credential {
        binding_id: h.world.next_id(),
    };
    for (capability, scope) in [
        ("network.connect", network.clone()),
        ("secrets.use", credential.clone()),
    ] {
        let issued = CapabilityGrant {
            id: h.world.next_id(),
            principal_id: b.principal_id,
            subject,
            capability: capability.parse::<Capability>().unwrap(),
            resource_scope: scope,
            constraints: GrantConstraints::default(),
            issued_by: GrantIssuer::Approval {
                approval_id: h.world.next_id(),
            },
            reason: "a test fixture".into(),
            parent_grant_id: None,
            lifetime: GrantLifetime::Operation,
            delegation_policy: DelegationPolicy::default(),
            created_at: h.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        };
        commit(
            &h,
            StreamRef::capability(issued.id),
            DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&issued)),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                issued.clone(),
            ))],
        )
        .unwrap();
        let connection = h.db.reader().unwrap();
        assert_eq!(grant::get(&connection, issued.id).unwrap().unwrap(), issued);
    }
    let held = grant::list_active_for_subject(&h.db.reader().unwrap(), subject).unwrap();
    assert_eq!(held.len(), 2);
    let asked = ResourceScope::Network {
        destinations: vec!["static.crates.io:443".parse().unwrap()],
    };
    assert!(held.iter().any(|g| g.resource_scope.contains(&asked)));
    let wider = ResourceScope::Network {
        destinations: vec!["crates.io:443".parse().unwrap()],
    };
    assert!(!held.iter().any(|g| g.resource_scope.contains(&wider)));
}

fn resource(extension_id: ExtensionId, uri: &str, template: bool) -> IntegrationResource {
    IntegrationResource {
        extension_id,
        uri: uri.into(),
        template,
        name: uri.rsplit('/').next().unwrap_or(uri).into(),
        title: Some("A file".into()),
        description: None,
        media_type: Some("text/markdown".into()),
        catalog_version: 1,
    }
}

fn prompt(extension_id: ExtensionId, name: &str) -> IntegrationPrompt {
    IntegrationPrompt {
        extension_id,
        name: name.into(),
        title: None,
        description: Some("triage an issue".into()),
        arguments: vec![
            PromptArgument {
                name: "issue".into(),
                description: Some("its number".into()),
                required: true,
            },
            PromptArgument {
                name: "label".into(),
                description: None,
                required: false,
            },
        ],
        catalog_version: 1,
    }
}

fn list_everything(
    h: &Harness,
    extension: &Extension,
    version: u64,
    resources: Vec<IntegrationResource>,
    prompts: Vec<IntegrationPrompt>,
) -> Result<(), StoreError> {
    list_at(
        h,
        extension,
        version,
        Some("2025-06-18"),
        resources,
        prompts,
    )
}

fn list_at(
    h: &Harness,
    extension: &Extension,
    version: u64,
    protocol_version: Option<&str>,
    resources: Vec<IntegrationResource>,
    prompts: Vec<IntegrationPrompt>,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::IntegrationCatalogUpdated(IntegrationCatalogUpdated {
            changed: Vec::new(),
            changed_unnamed: 0,
            extension_id: extension.id,
            identity: extension.identity.clone(),
            catalog_version: version,
            listed: 0,
            added: 0,
            removed: 0,
            resources: u32::try_from(resources.len()).unwrap(),
            prompts: u32::try_from(prompts.len()).unwrap(),
        }),
        vec![StateMutation::ReplaceIntegrationCatalog {
            extension_id: extension.id,
            catalog_version: version,
            protocol_version: protocol_version.map(str::to_owned),
            server_description: None,
            tools: Vec::new(),
            resources,
            prompts,
        }],
    )
}

// An MCP server's resources, templates and prompts are recorded with its
// catalog, read back whole at its version, and replaced whole by the next
// listing, so a URI no longer listed is not kept; one listed twice, another
// integration's, or one the domain refuses is refused with the catalog.
#[test]
fn resources_and_prompts_are_replaced_whole_with_each_listing() {
    let h = Harness::new();
    let github = integration(&h, "github");
    let readme = resource(github.id, "file:///repo/README.md", false);
    let template = resource(github.id, "file:///repo/{path}", true);
    let triage = prompt(github.id, "triage");
    list_everything(
        &h,
        &github,
        1,
        vec![readme.clone(), template.clone()],
        vec![triage.clone()],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        extension::resources(&connection, github.id).unwrap(),
        vec![readme.clone(), template.clone()]
    );
    assert_eq!(
        extension::prompts(&connection, github.id).unwrap(),
        vec![triage.clone()]
    );

    let mut changelog = resource(github.id, "file:///repo/CHANGELOG.md", false);
    changelog.catalog_version = 2;
    list_everything(&h, &github, 2, vec![changelog.clone()], Vec::new()).unwrap();
    assert_eq!(
        extension::resources(&connection, github.id).unwrap(),
        vec![changelog.clone()],
        "the README no longer listed is not kept"
    );
    assert!(
        extension::prompts(&connection, github.id)
            .unwrap()
            .is_empty()
    );

    let other = integration(&h, "gitlab");
    for (resources, prompts) in [
        (vec![changelog.clone(), changelog.clone()], Vec::new()),
        (Vec::new(), vec![triage.clone(), triage.clone()]),
        (vec![resource(other.id, "file:///x", false)], Vec::new()),
        (
            vec![IntegrationResource {
                uri: "file:///a\nb".into(),
                ..changelog.clone()
            }],
            Vec::new(),
        ),
        (
            Vec::new(),
            vec![IntegrationPrompt {
                arguments: vec![triage.arguments[0].clone(), triage.arguments[0].clone()],
                ..triage.clone()
            }],
        ),
    ] {
        assert!(list_everything(&h, &github, 3, resources, prompts).is_err());
    }
    assert_eq!(
        extension::resources(&connection, github.id).unwrap(),
        vec![changelog],
        "a refused listing changes nothing"
    );
}

// A remote agent lists no resources or prompts.
#[test]
fn a_remote_agent_is_refused_resources_and_prompts() {
    let h = Harness::new();
    let agent = remote_agent(&h, "helper");
    // Listed with no MCP revision, so only the refusal of the items stands
    // in the way, and each names what it refused.
    let resources = list_at(
        &h,
        &agent,
        1,
        None,
        vec![resource(agent.id, "file:///x", false)],
        Vec::new(),
    )
    .unwrap_err();
    assert!(
        resources
            .to_string()
            .contains("only an MCP server has resources"),
        "{resources}"
    );
    let prompts =
        list_at(&h, &agent, 1, None, Vec::new(), vec![prompt(agent.id, "p")]).unwrap_err();
    assert!(
        prompts
            .to_string()
            .contains("only an MCP server has prompts"),
        "{prompts}"
    );
}

// An OAUTH binding is an integration's, read from its own session alone, and
// round-trips with what its sign-in needs and never a token; the store refuses
// one of another integration's session, and a session read for an API key.
#[test]
fn an_oauth_binding_round_trips_and_is_read_from_its_own_session_alone() {
    let h = Harness::new();
    let b = h.bootstrap();
    let binding = CredentialBinding {
        destinations: Vec::new(),
        reveal: false,
        injection: None,
        id: h.world.next_id(),
        name: "github-oauth".into(),
        credential_type: CredentialType::OAuth,
        provider_or_integration: "github".into(),
        principal_id: b.principal_id,
        storage_ref: vec![CredentialSource::OAuthSession {
            integration: "github".into(),
            issuer: Some("https://github.com/login/oauth".into()),
            client_id: Some("Iv1.abcdef".into()),
            redirect_port: Some(8_765),
            scopes: vec!["repo".into()],
        }],
        policy_tags: Vec::new(),
        status: CredentialStatus::Active,
    };
    let record = |binding: &CredentialBinding| {
        commit(
            &h,
            StreamRef::system(),
            DomainEvent::CredentialBindingRecorded(CredentialBindingRecorded {
                binding: binding.clone(),
            }),
            vec![StateMutation::RecordCredentialBinding(Box::new(
                binding.clone(),
            ))],
        )
    };
    record(&binding).unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        credential::find(&connection, "github-oauth").unwrap(),
        Some(binding.clone())
    );
    let mut other = binding.clone();
    other.id = h.world.next_id();
    other.name = "gitlab-oauth".into();
    other.provider_or_integration = "gitlab".into();
    assert!(matches!(record(&other), Err(StoreError::Domain(_))));
    let mut keyed = binding.clone();
    keyed.id = h.world.next_id();
    keyed.name = "github-key".into();
    keyed.credential_type = CredentialType::ApiKey;
    assert!(matches!(record(&keyed), Err(StoreError::Domain(_))));
}

// A listing writes a tool's definition digest every time, and what was accepted
// only when it accepts it, its digest and definition together; a listing that
// accepts nothing keeps what was accepted, so it never undoes a person's
// acceptance that committed while it was read. One that names an accepted
// digest without its definition, or the reverse, is refused.
#[test]
fn a_listing_keeps_what_was_accepted_unless_it_accepts_it() {
    let h = Harness::new();
    let github = integration(&h, "github");
    let digest = |byte: u8| ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap();
    let definition = |description: &str| oath_core::extension::ToolDefinition {
        description: description.into(),
        input_schema: serde_json::json!({"type": "object"}),
    };
    let mut first = tool(github.id, "github", "search");
    first.definition_digest = Some(digest(1));
    first.accepted_digest = Some(digest(1));
    first.accepted = Some(definition("search does a thing"));
    list_catalog(&h, &github, 1, vec![first]).unwrap();
    let read = || {
        extension::find_tool(&h.db.reader().unwrap(), "mcp.github.search")
            .unwrap()
            .unwrap()
    };
    assert_eq!(read().accepted_digest, Some(digest(1)));
    assert_eq!(read().accepted, Some(definition("search does a thing")));

    let mut changed = tool(github.id, "github", "search");
    changed.description = "search does another thing".into();
    changed.definition_digest = Some(digest(2));
    list_catalog(&h, &github, 2, vec![changed]).unwrap();
    let kept = read();
    assert_eq!(kept.definition_digest, Some(digest(2)));
    assert_eq!(kept.accepted_digest, Some(digest(1)), "kept");
    assert_eq!(
        kept.accepted,
        Some(definition("search does a thing")),
        "kept"
    );
    assert!(kept.held_back());

    for (accepted_digest, accepted) in [(Some(digest(3)), None), (None, Some(definition("half")))] {
        let mut half = tool(github.id, "github", "search");
        half.definition_digest = Some(digest(3));
        half.accepted_digest = accepted_digest;
        half.accepted = accepted;
        assert!(matches!(
            list_catalog(&h, &github, 3, vec![half]),
            Err(StoreError::Domain(_))
        ));
    }
    assert_eq!(read().accepted_digest, Some(digest(1)), "nothing written");
}

// An acceptance commits only at the digest its tool is listed at now, copying
// the definition listed as the one accepted; one at a digest a listing has
// replaced since is refused whole, its event with it, so no definition a person
// never saw is accepted; a tool never listed is not found.
#[test]
fn an_acceptance_commits_only_at_the_digest_listed_now() {
    let h = Harness::new();
    let github = integration(&h, "github");
    let digest = |byte: u8| ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap();
    let mut listed = tool(github.id, "github", "search");
    listed.definition_digest = Some(digest(2));
    list_catalog(&h, &github, 1, vec![listed]).unwrap();
    let accept = |tool: &str, at: u8| {
        commit(
            &h,
            StreamRef::extension(github.id),
            DomainEvent::IntegrationToolsAccepted(oath_core::event::IntegrationToolsAccepted {
                extension_id: github.id,
                tools: vec![oath_core::event::AcceptedTool {
                    tool: tool.into(),
                    digest: digest(at),
                }],
                accepted_by: oath_core::principal::LOCAL_USER,
            }),
            vec![StateMutation::AcceptIntegrationTools {
                extension_id: github.id,
                tools: vec![oath_core::event::AcceptedTool {
                    tool: tool.into(),
                    digest: digest(at),
                }],
            }],
        )
    };
    let accepted_events = || {
        use oath_store::EventStore as _;
        oath_store::SqliteEventStore::from_writer(&h.writer)
            .read(&oath_store::EventQuery::for_stream(StreamRef::extension(
                github.id,
            )))
            .unwrap()
            .into_iter()
            .filter(|e| matches!(e.payload, DomainEvent::IntegrationToolsAccepted(_)))
            .count()
    };
    assert!(matches!(
        accept("search", 1),
        Err(StoreError::InvalidTransition { .. })
    ));
    assert!(matches!(
        accept("never", 2),
        Err(StoreError::NotFound { .. })
    ));
    assert_eq!(accepted_events(), 0, "refused whole, its event with it");
    let tool = extension::find_tool(&h.db.reader().unwrap(), "mcp.github.search")
        .unwrap()
        .unwrap();
    assert_eq!(tool.accepted_digest, None);
    accept("search", 2).unwrap();
    assert_eq!(accepted_events(), 1);
    let tool = extension::find_tool(&h.db.reader().unwrap(), "mcp.github.search")
        .unwrap()
        .unwrap();
    assert_eq!(tool.accepted_digest, Some(digest(2)));
    assert!(!tool.held_back());
    let accepted = tool.accepted.unwrap();
    assert_eq!(accepted.description, tool.description);
    assert_eq!(accepted.input_schema, tool.input_schema);
}

// The tools a session's agents selected, each with its selection, across every
// task of the session and none of another's.
#[test]
fn a_sessions_selections_are_its_own_tasks() {
    let h = Harness::new();
    let github = integration(&h, "github");
    list_catalog(&h, &github, 1, vec![tool(github.id, "github", "search")]).unwrap();
    let mine = h.bootstrap();
    let other = common::another(&h, &mine);
    for boot in [&mine, &other] {
        commit(
            &h,
            StreamRef::extension(github.id),
            DomainEvent::IntegrationCatalogUpdated(IntegrationCatalogUpdated {
                changed: Vec::new(),
                changed_unnamed: 0,
                prompts: 0,
                resources: 0,
                extension_id: github.id,
                identity: github.identity.clone(),
                catalog_version: 1,
                listed: 0,
                added: 0,
                removed: 0,
            }),
            vec![StateMutation::RecordIntegrationSelection(Box::new(
                oath_core::extension::IntegrationSelection {
                    agent_id: boot.agent_id,
                    task_id: boot.task_id,
                    extension_id: github.id,
                    local_name: "mcp.github.search".into(),
                    selected_at: h.now(),
                    last_used_at: h.now(),
                },
            ))],
        )
        .unwrap();
    }
    let selected = extension::session_selections(&h.db.reader().unwrap(), mine.session_id).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].task_id, mine.task_id);
}

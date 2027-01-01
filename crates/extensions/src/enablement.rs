//! A person's enable and disable of an extension, and the project lock
//! written from them.
//!
//! Enabling records `extension.enabled`, attributed to the person, with the
//! digest the extension has now, which a project's executable skill or MCP
//! server needs before it takes part; disabling records `extension.disabled`
//! with the cause `PERSON`. Both are acts of a person, never of an agent, and
//! neither grants anything: an enabled extension still acts only through the
//! capabilities of whoever uses it.
//!
//! A remote agent is enabled at the digest of the card the host last read,
//! which a person was shown, and a card read since that differs disables it.
//!
//! A runtime plugin is enabled at the digest of the version installed, which
//! is what runs, and its enabling creates, in the same commit, the rule that
//! lets its runs see the trace at the visibility the person chose:
//! `history.read` over its `Trace` scope, a user-layer `ALLOW`. Disabling it
//! revokes the rule with it (a standing answer is a rule, never an immortal
//! grant).
//!
//! `.oath/extensions.lock` is derived, never authority. It is written from
//! the store's records for a person to read and to commit: an entry a
//! repository delivers enables nothing, and where the two disagree the store
//! wins. Each entry is keyed by the extension's path within the project, and
//! records its class, publisher, name, version and digest.

use std::path::Path;

use oath_core::artifact::ContentDigest;
use oath_core::capability::{
    Capability, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, ResourceMatch, ResourceScope,
};
use oath_core::event::{
    DisableCause, DomainEvent, ExtensionDisabled, ExtensionEnabled, NewEvent, PolicyRuleCreated,
    PolicyRuleRevoked, StreamRef,
};
use oath_core::extension::{
    EditorServerReach, Extension, ExtensionClass, ExtensionSource, ExtensionStatus,
};
use oath_core::ids::{ExtensionId, PrincipalId, WorkspaceId};
use oath_core::plugin::ExportVisibility;
use oath_core::time::Clock;
use oath_store::repository::editor_server;
use oath_store::repository::extension as extension_repo;
use oath_store::repository::policy as policy_repo;
use oath_store::{Database, EventWriter, StateMutation, StoreError};

/// Where a project's lock is, within its root.
pub const LOCK_PATH: &str = ".oath/extensions.lock";

/// Why an enable or a disable did not happen.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnablementError {
    /// No extension has that id.
    #[error("extension {0} is not known to this host")]
    NotFound(ExtensionId),
    /// The extension's digest is not the one the person was shown.
    #[error(
        "the extension has changed since it was shown (now {now}); look at it again before \
         enabling it"
    )]
    Changed {
        /// Its digest now.
        now: ContentDigest,
    },
    /// A visibility was given for an extension that is not a runtime plugin.
    #[error("only a runtime plugin is given a visibility of the trace")]
    NotAPlugin,
    /// What a server may do was given for an extension no editor passed.
    #[error("only a server your editor passed is told what it may do as it is enabled")]
    NotAnEditors,
    /// A runtime plugin is enabled at what was installed, and none was.
    #[error("the plugin is not installed; install it with `oath extension install` first")]
    NotInstalled,
    /// A remote agent is enabled at the card a person was shown, and none
    /// has been read under its configuration.
    #[error(
        "the remote agent's card has not been read; read it with `oath extension fetch` and \
         look at it first"
    )]
    NoCard,
    /// The project's lock could not be written; the record stands.
    #[error("the project's {LOCK_PATH} could not be written: {0}")]
    Lock(std::io::Error),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Enable `extension_id` as `by`, at the digest it has now, which must be
/// `expected` when one is given: the digest the person was shown, so what
/// they enable is what they looked at. Enabling one already enabled at that
/// digest records nothing. Returns the record.
///
/// # Errors
///
/// Returns [`EnablementError`] naming what stopped it.
///
/// A runtime plugin is enabled at the digest of the version installed, and
/// `visibility` is the most of the trace its runs may see, `METADATA` when
/// none is given; its rule is created with it, and enabling it again at
/// another visibility replaces the rule. `visibility` is refused for any
/// other extension.
pub fn enable(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    extension_id: ExtensionId,
    by: PrincipalId,
    expected: Option<&ContentDigest>,
    visibility: Option<ExportVisibility>,
) -> Result<Extension, EnablementError> {
    let mut record = extension_repo::get(&db.reader()?, extension_id)?
        .ok_or(EnablementError::NotFound(extension_id))?;
    if record.identity.class == ExtensionClass::RuntimePlugin {
        return enable_plugin(
            db,
            writer,
            clock,
            record,
            by,
            expected,
            visibility.unwrap_or(ExportVisibility::Metadata),
        );
    }
    if visibility.is_some() {
        return Err(EnablementError::NotAPlugin);
    }
    // A remote agent's digest is its card's; anything else's, its own.
    let digest = match extension_repo::get_remote_agent(&db.reader()?, extension_id)? {
        Some(agent) => agent.card.ok_or(EnablementError::NoCard)?.digest,
        None => record.identity.digest.clone(),
    };
    if expected.is_some_and(|expected| *expected != digest) {
        return Err(EnablementError::Changed { now: digest });
    }
    if record.status == ExtensionStatus::Enabled && record.enabled_digest.as_ref() == Some(&digest)
    {
        return Ok(record);
    }
    record.status = ExtensionStatus::Enabled;
    record.enabled_digest = Some(digest);
    record.updated_at = clock.now();
    writer.commit(
        NewEvent::builder(
            StreamRef::extension(record.id),
            record.updated_at,
            DomainEvent::ExtensionEnabled(ExtensionEnabled {
                extension_id: record.id,
                identity: record.identity.clone(),
                enabled_by: by,
                reach: None,
            }),
        )
        .principal(by)
        .build(),
        vec![StateMutation::RecordExtension(Box::new(record.clone()))],
    )?;
    Ok(record)
}

/// Enable the server a person's editor passed, `extension_id`, as `by`, at the digest it has now, which
/// must be `expected` when one is given, to do what `reach` says; and remember it, called `name` by its
/// editor, for `folder`, the one its session works in, with the `home` it keeps, so that the same server is
/// not asked about there again. Enabling one enabled so already records nothing.
///
/// # Errors
///
/// As [`enable`], and [`EnablementError::NotAnEditors`] for an extension that is none.
#[allow(clippy::too_many_arguments)]
pub fn enable_editor_server(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    extension_id: ExtensionId,
    by: PrincipalId,
    expected: Option<&ContentDigest>,
    (folder, name, home): (&str, &str, Option<&str>),
    reach: EditorServerReach,
) -> Result<Extension, EnablementError> {
    let mut record = extension_repo::get(&db.reader()?, extension_id)?
        .ok_or(EnablementError::NotFound(extension_id))?;
    if record.source != ExtensionSource::Editor {
        return Err(EnablementError::NotAnEditors);
    }
    let digest = record.identity.digest.clone();
    if expected.is_some_and(|expected| *expected != digest) {
        return Err(EnablementError::Changed { now: digest });
    }
    let remembered = editor_server::enabled(&db.reader()?, folder, &digest)?;
    if record.takes_part() && remembered.is_some_and(|known| known.reach == reach) {
        return Ok(record);
    }
    record.status = ExtensionStatus::Enabled;
    record.enabled_digest = Some(digest.clone());
    record.updated_at = clock.now();
    writer.commit(
        NewEvent::builder(
            StreamRef::extension(record.id),
            record.updated_at,
            DomainEvent::ExtensionEnabled(ExtensionEnabled {
                extension_id: record.id,
                identity: record.identity.clone(),
                enabled_by: by,
                reach: Some(reach),
            }),
        )
        .principal(by)
        .build(),
        vec![
            StateMutation::RecordExtension(Box::new(record.clone())),
            StateMutation::EnableEditorServer(Box::new(editor_server::EnabledServer {
                folder: folder.to_owned(),
                name: name.to_owned(),
                digest,
                reach,
                home: home.map(str::to_owned),
                enabled_by: by,
            })),
        ],
    )?;
    Ok(record)
}

/// Disable `extension_id` as `by`. Disabling one already disabled records
/// nothing. Returns the record. A server an editor passed, `editors`, its session's folder and its name as
/// its editor has it, is enabled there no more.
///
/// # Errors
///
/// Returns [`EnablementError`] naming what stopped it.
pub fn disable(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    extension_id: ExtensionId,
    by: PrincipalId,
    editors: Option<(&str, &str)>,
) -> Result<Extension, EnablementError> {
    let mut record = extension_repo::get(&db.reader()?, extension_id)?
        .ok_or(EnablementError::NotFound(extension_id))?;
    if record.status == ExtensionStatus::Disabled {
        return Ok(record);
    }
    record.status = ExtensionStatus::Disabled;
    record.enabled_digest = None;
    record.updated_at = clock.now();
    let disabled = NewEvent::builder(
        StreamRef::extension(record.id),
        record.updated_at,
        DomainEvent::ExtensionDisabled(ExtensionDisabled {
            extension_id: record.id,
            identity: record.identity.clone(),
            cause: DisableCause::Person,
            disabled_by: Some(by),
        }),
    )
    .id(writer.ids().next())
    .principal(by)
    .build();
    // A plugin's rule goes with it, in the same commit.
    let mut batch = Vec::new();
    if record.identity.class == ExtensionClass::RuntimePlugin {
        batch = revocations(
            db,
            clock,
            record.id,
            by,
            disabled.id,
            "the plugin was disabled",
        )?;
    }
    let mut mutations = vec![StateMutation::RecordExtension(Box::new(record.clone()))];
    if record.source == ExtensionSource::Editor
        && let Some((folder, name)) = editors
    {
        mutations.push(StateMutation::ForgetEditorServer {
            folder: folder.to_owned(),
            name: name.to_owned(),
        });
    }
    batch.insert(0, (disabled, mutations));
    writer.commit_all(batch)?;
    Ok(record)
}

/// Forget, as `by`, that the server an editor calls `name` is enabled in `folder`, where no session has it
/// to disable. Whether there was one.
///
/// # Errors
///
/// The store's.
pub fn forget_editor_server(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    by: PrincipalId,
    (folder, name): (&str, &str),
) -> Result<bool, EnablementError> {
    let known = editor_server::all(&db.reader()?)?;
    if !(known.iter()).any(|one| one.folder == folder && one.name == name) {
        return Ok(false);
    }
    let forgotten = DomainEvent::EditorServerForgotten(oath_core::event::EditorServerForgotten {
        folder: folder.to_owned(),
        name: name.to_owned(),
        forgotten_by: by,
    });
    writer.commit(
        NewEvent::builder(StreamRef::system(), clock.now(), forgotten)
            .principal(by)
            .build(),
        vec![StateMutation::ForgetEditorServer {
            folder: folder.to_owned(),
            name: name.to_owned(),
        }],
    )?;
    Ok(true)
}

/// Enable the runtime plugin `record` at the digest it has installed, with
/// its rule at `visibility`.
fn enable_plugin(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    mut record: Extension,
    by: PrincipalId,
    expected: Option<&ContentDigest>,
    visibility: ExportVisibility,
) -> Result<Extension, EnablementError> {
    let Some(installed) = record.installed_identity.clone() else {
        return Err(EnablementError::NotInstalled);
    };
    if expected.is_some_and(|digest| *digest != installed.digest) {
        return Err(EnablementError::Changed {
            now: installed.digest,
        });
    }
    let rules = plugin_rules(db, record.id)?;
    let enabled_here = record.status == ExtensionStatus::Enabled
        && record.enabled_digest.as_ref() == Some(&installed.digest);
    let wanted = trace_scope(record.id, visibility);
    if enabled_here
        && rules.len() == 1
        && matches!(&rules[0].matcher, PolicyMatcher::Capability {
            resource: ResourceMatch::Scope { resource_scope }, ..
        } if *resource_scope == wanted)
    {
        return Ok(record);
    }
    record.status = ExtensionStatus::Enabled;
    record.enabled_digest = Some(installed.digest.clone());
    record.updated_at = clock.now();
    let enabled = NewEvent::builder(
        StreamRef::extension(record.id),
        record.updated_at,
        DomainEvent::ExtensionEnabled(ExtensionEnabled {
            extension_id: record.id,
            identity: installed,
            enabled_by: by,
            reach: None,
        }),
    )
    .id(writer.ids().next())
    .principal(by)
    .build();
    let cause = enabled.id;
    let mut batch = vec![(
        enabled,
        vec![StateMutation::RecordExtension(Box::new(record.clone()))],
    )];
    batch.extend(revocations(
        db,
        clock,
        record.id,
        by,
        cause,
        "the plugin was enabled again at another visibility",
    )?);
    let rule = PolicyRule {
        id: writer.ids().next(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Allow,
        matcher: PolicyMatcher::Capability {
            capability: history_read(),
            resource: ResourceMatch::Scope {
                resource_scope: wanted,
            },
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: record.updated_at,
        revoked_at: None,
    };
    batch.push((
        NewEvent::builder(
            StreamRef::system(),
            rule.created_at,
            DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
        )
        .principal(by)
        .caused_by(cause)
        .build(),
        vec![StateMutation::InsertPolicyRule(Box::new(rule))],
    ));
    writer.commit_all(batch)?;
    Ok(record)
}

/// The capability a plugin's trace is read.
#[must_use]
pub fn history_read() -> Capability {
    "history.read"
        .parse()
        .expect("history.read is a valid capability")
}

/// A plugin's trace at `visibility`.
#[must_use]
pub fn trace_scope(plugin_id: ExtensionId, visibility: ExportVisibility) -> ResourceScope {
    ResourceScope::Trace {
        plugin_id,
        visibility,
    }
}

/// The rules standing for `plugin_id`'s trace: `history.read` over a
/// `Trace` scope naming it, not revoked.
///
/// # Errors
///
/// Returns the store's error.
pub fn plugin_rules(db: &Database, plugin_id: ExtensionId) -> Result<Vec<PolicyRule>, StoreError> {
    Ok(
        policy_repo::list_for_capability(&db.reader()?, &history_read())?
            .into_iter()
            .filter(|rule| {
                rule.revoked_at.is_none()
                    && matches!(&rule.matcher, PolicyMatcher::Capability {
                    resource: ResourceMatch::Scope {
                        resource_scope: ResourceScope::Trace { plugin_id: named, .. },
                    },
                    ..
                } if *named == plugin_id)
            })
            .collect(),
    )
}

/// The revocation of each rule standing for `plugin_id`, caused by `cause`.
fn revocations(
    db: &Database,
    clock: &dyn Clock,
    plugin_id: ExtensionId,
    by: PrincipalId,
    cause: oath_core::ids::EventId,
    reason: &str,
) -> Result<Vec<(NewEvent, Vec<StateMutation>)>, StoreError> {
    Ok(plugin_rules(db, plugin_id)?
        .into_iter()
        .map(|rule| {
            (
                NewEvent::builder(
                    StreamRef::system(),
                    clock.now(),
                    DomainEvent::PolicyRuleRevoked(PolicyRuleRevoked {
                        rule_id: rule.id,
                        reason: reason.to_owned(),
                    }),
                )
                .principal(by)
                .caused_by(cause)
                .build(),
                vec![StateMutation::RevokePolicyRule { rule_id: rule.id }],
            )
        })
        .collect())
}

/// `location` as a path within the project at `root`, or `None` when it
/// does not lie within it.
#[must_use]
pub fn within_project(root: &Path, location: &str) -> Option<String> {
    Path::new(location)
        .strip_prefix(root)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|p| !p.is_empty())
}

fn class_name(class: ExtensionClass) -> &'static str {
    match class {
        ExtensionClass::DeclarativeSkill => "DECLARATIVE_SKILL",
        ExtensionClass::ExecutableSkill => "EXECUTABLE_SKILL",
        ExtensionClass::ExternalIntegration => "EXTERNAL_INTEGRATION",
        ExtensionClass::RuntimePlugin => "RUNTIME_PLUGIN",
    }
}

/// A TOML basic string: quoted, with what TOML escapes escaped.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The lock's text for the project at `root`, from `records`: every one of
/// its extensions a person enabled, in path order, at the digest enabled.
#[must_use]
pub fn lock_text(root: &Path, workspace_id: WorkspaceId, records: &[Extension]) -> String {
    let mut entries: Vec<(String, &Extension)> = records
        .iter()
        .filter(|r| {
            r.source == ExtensionSource::Project
                && r.workspace_id == Some(workspace_id)
                && r.status == ExtensionStatus::Enabled
                && r.enabled_digest.is_some()
        })
        .filter_map(|r| within_project(root, &r.location).map(|path| (path, r)))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut text = String::from(
        "# Written by oath from what a person enabled in this project. It enables nothing:\n\
         # what takes part is what the host recorded, and where the two disagree the\n\
         # host's record wins. Commit it so others can see what was enabled.\n\
         schema_version = 1\n",
    );
    for (path, record) in entries {
        let identity = &record.identity;
        let digest = record
            .enabled_digest
            .as_ref()
            .expect("filtered to enabled records");
        text.push_str(&format!(
            "\n[extensions.{}]\nclass = {}\npublisher = {}\nname = {}\nversion = {}\ndigest = {}\n",
            quoted(&path),
            quoted(class_name(identity.class)),
            quoted(&identity.publisher),
            quoted(&identity.name),
            quoted(&identity.version),
            quoted(&digest.to_string()),
        ));
    }
    text
}

/// Write the lock of the project at `root` from the store, through
/// handles that follow no link.
///
/// # Errors
///
/// Returns the store's error, or [`EnablementError::Lock`] for a write that
/// failed: a link on the way, or a directory that could not be written.
pub fn write_lock(
    db: &Database,
    root: &Path,
    workspace_id: WorkspaceId,
) -> Result<(), EnablementError> {
    let records = extension_repo::list(&db.reader()?)?;
    let text = lock_text(root, workspace_id, &records);
    oath_execution::isolation::write_project_file(root, LOCK_PATH, text.as_bytes())
        .map_err(EnablementError::Lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_entry_is_quoted_whatever_the_path_holds() {
        assert_eq!(quoted("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(quoted("x\ny"), "\"x\\u000Ay\"");
        assert_eq!(
            within_project(Path::new("/repo"), "/repo/.oath/skills/audit"),
            Some(".oath/skills/audit".to_owned())
        );
        assert_eq!(within_project(Path::new("/repo"), "/elsewhere"), None);
    }
}

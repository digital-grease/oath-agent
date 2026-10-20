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
//! `.oath/extensions.lock` is derived, never authority. It is written from
//! the store's records for a person to read and to commit: an entry a
//! repository delivers enables nothing, and where the two disagree the store
//! wins. Each entry is keyed by the extension's path within the project, and
//! records its class, publisher, name, version and digest.

use std::path::Path;

use oath_core::artifact::ContentDigest;
use oath_core::event::{
    DisableCause, DomainEvent, ExtensionDisabled, ExtensionEnabled, NewEvent, StreamRef,
};
use oath_core::extension::{Extension, ExtensionClass, ExtensionSource, ExtensionStatus};
use oath_core::ids::{ExtensionId, PrincipalId, WorkspaceId};
use oath_core::time::Clock;
use oath_store::repository::extension as extension_repo;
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
pub fn enable(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    extension_id: ExtensionId,
    by: PrincipalId,
    expected: Option<&ContentDigest>,
) -> Result<Extension, EnablementError> {
    let mut record = extension_repo::get(&db.reader()?, extension_id)?
        .ok_or(EnablementError::NotFound(extension_id))?;
    if expected.is_some_and(|digest| *digest != record.identity.digest) {
        return Err(EnablementError::Changed {
            now: record.identity.digest,
        });
    }
    if record.status == ExtensionStatus::Enabled
        && record.enabled_digest.as_ref() == Some(&record.identity.digest)
    {
        return Ok(record);
    }
    record.status = ExtensionStatus::Enabled;
    record.enabled_digest = Some(record.identity.digest.clone());
    record.updated_at = clock.now();
    writer.commit(
        NewEvent::builder(
            StreamRef::extension(record.id),
            record.updated_at,
            DomainEvent::ExtensionEnabled(ExtensionEnabled {
                extension_id: record.id,
                identity: record.identity.clone(),
                enabled_by: by,
            }),
        )
        .principal(by)
        .build(),
        vec![StateMutation::RecordExtension(Box::new(record.clone()))],
    )?;
    Ok(record)
}

/// Disable `extension_id` as `by`. Disabling one already disabled records
/// nothing. Returns the record.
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
) -> Result<Extension, EnablementError> {
    let mut record = extension_repo::get(&db.reader()?, extension_id)?
        .ok_or(EnablementError::NotFound(extension_id))?;
    if record.status == ExtensionStatus::Disabled {
        return Ok(record);
    }
    record.status = ExtensionStatus::Disabled;
    record.enabled_digest = None;
    record.updated_at = clock.now();
    writer.commit(
        NewEvent::builder(
            StreamRef::extension(record.id),
            record.updated_at,
            DomainEvent::ExtensionDisabled(ExtensionDisabled {
                extension_id: record.id,
                identity: record.identity.clone(),
                cause: DisableCause::Person,
                disabled_by: Some(by),
            }),
        )
        .principal(by)
        .build(),
        vec![StateMutation::RecordExtension(Box::new(record.clone()))],
    )?;
    Ok(record)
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

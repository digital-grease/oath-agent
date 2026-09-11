//! Deterministic JSON Schema generation.
//!
//! The design requires the protocol definition to generate JSON Schema (and,
//! later, TypeScript and Python types) from the canonical Rust source, the
//! generated artifacts to be deterministic and checked for drift in CI.
//!
//! Determinism is what makes the check meaningful: `oath schema emit` followed
//! by `git diff --exit-code schemas/` fails exactly when a protocol change was
//! made without regenerating, and never for any other reason.

use std::collections::BTreeMap;

use schemars::{JsonSchema, schema_for};

/// One generated schema document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedSchema {
    /// The file name, without a directory.
    pub file_name: String,
    /// The document's contents, newline-terminated.
    pub contents: String,
}

fn generate<T: JsonSchema>(name: &str) -> GeneratedSchema {
    let schema = schema_for!(T);
    // Pretty-printed so a diff is readable; `serde_json` writes object keys in
    // the order `schemars` produced them, which is a pure function of the type.
    let mut contents =
        serde_json::to_string_pretty(&schema).expect("a generated schema is always serializable");
    contents.push('\n');
    GeneratedSchema {
        file_name: format!("{name}.schema.json"),
        contents,
    }
}

/// Every schema this build publishes, keyed by file name.
///
/// The roots are the types that cross the wire on their own. Nested types are
/// emitted as `$defs` within them, so adding a field to a DTO shows up in the
/// diff of whichever roots actually carry it.
///
/// `vocabularies` is the exception, and deliberate. Makes every domain
/// vocabulary crossing this boundary a converted wire vocabulary, puts the
/// mapping in the generated schema. A vocabulary carried only inside an event
/// body would not reach any root while event bodies remain untyped, so it would
/// be a public contract with nothing published about it. This root exists so
/// each one is published on its own terms, whether or not something currently
/// carries it.
#[must_use]
pub fn all() -> BTreeMap<String, GeneratedSchema> {
    let documents = vec![
        generate::<crate::envelope::CommandEnvelope>("command-envelope"),
        generate::<crate::envelope::ResponseEnvelope>("response-envelope"),
        generate::<crate::envelope::EventFrame>("event-frame"),
        generate::<crate::envelope::Hello>("hello"),
        generate::<crate::envelope::HelloResult>("hello-result"),
        generate::<crate::command::Method>("method"),
        generate::<crate::command::Request>("request"),
        generate::<crate::command::Response>("response"),
        generate::<crate::dto::SessionSnapshot>("session-snapshot"),
        generate::<crate::dto::Vocabularies>("vocabularies"),
        generate::<crate::error::ProtocolError>("protocol-error"),
    ];
    documents
        .into_iter()
        .map(|d| (d.file_name.clone(), d))
        .collect()
}

/// Write every schema into `directory`, replacing what is there.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] if the directory cannot be created
/// or a file cannot be written.
pub fn write_all(directory: &std::path::Path) -> std::io::Result<Vec<String>> {
    std::fs::create_dir_all(directory)?;
    let mut written = Vec::new();
    for (file_name, document) in all() {
        std::fs::write(directory.join(&file_name), &document.contents)?;
        written.push(file_name);
    }
    Ok(written)
}

/// Compare the schemas on disk with the ones this build would generate.
///
/// Returns the file names that differ, are missing, or are unexpected. An empty
/// result means the checked-in schemas are current.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] if `directory` cannot be read.
pub fn drift(directory: &std::path::Path) -> std::io::Result<Vec<String>> {
    let expected = all();
    let mut differences = Vec::new();

    for (file_name, document) in &expected {
        let path = directory.join(file_name);
        match std::fs::read_to_string(&path) {
            Ok(found) if found == document.contents => {}
            Ok(_) => differences.push(format!("{file_name} is out of date")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                differences.push(format!("{file_name} is missing"));
            }
            Err(e) => return Err(e),
        }
    }

    if directory.exists() {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".schema.json") && !expected.contains_key(&name) {
                differences.push(format!("{name} is no longer generated"));
            }
        }
    }

    differences.sort();
    Ok(differences)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_is_deterministic() {
        // The drift check is only meaningful if regenerating twice produces
        // identical bytes.
        assert_eq!(all(), all());
    }

    #[test]
    fn every_root_generates_a_non_trivial_document() {
        let documents = all();
        assert!(documents.len() >= 10);
        for (name, document) in &documents {
            assert!(name.ends_with(".schema.json"));
            assert!(document.contents.ends_with('\n'));
            let parsed: serde_json::Value = serde_json::from_str(&document.contents).unwrap();
            assert!(parsed.get("$schema").is_some(), "{name} has no $schema");
        }
    }

    #[test]
    fn identifiers_are_described_as_prefixed_strings() {
        // The generated schema must tell a non-Rust client what a `SessionId`
        // looks like, or the SDKs derived from it will guess.
        let documents = all();
        let snapshot = &documents["session-snapshot.schema.json"].contents;
        assert!(
            snapshot.contains("session_<uuid>"),
            "SessionId lost its pattern description"
        );
    }

    #[test]
    fn round_tripping_a_temp_directory_reports_no_drift() {
        let dir = tempfile::tempdir().unwrap();
        write_all(dir.path()).unwrap();
        assert!(drift(dir.path()).unwrap().is_empty());

        // A stale file is reported rather than ignored.
        std::fs::write(dir.path().join("method.schema.json"), "{}\n").unwrap();
        let differences = drift(dir.path()).unwrap();
        assert_eq!(differences, vec!["method.schema.json is out of date"]);

        // So is a leftover from a type that no longer exists.
        write_all(dir.path()).unwrap();
        std::fs::write(dir.path().join("removed.schema.json"), "{}\n").unwrap();
        assert_eq!(
            drift(dir.path()).unwrap(),
            vec!["removed.schema.json is no longer generated"]
        );
    }

    #[test]
    fn a_missing_directory_reports_everything_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nowhere");
        let differences = drift(&missing).unwrap();
        assert_eq!(differences.len(), all().len());
        assert!(differences.iter().all(|d| d.ends_with("is missing")));
    }
}

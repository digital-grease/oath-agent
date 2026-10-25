//! What a person's editor sends with a prompt.
//!
//! A prompt's text is the person's instruction. What the editor attached to
//! it is the content of a file as the editor showed it, perhaps unsaved, and
//! is evidence, never instruction: each is stored whole as an artifact the
//! message's event names, and compiled as an `EDITOR_CONTEXT` fragment at the
//! authority of external evidence, below the instruction.
//!
//! An attachment is taken only for a `file:` URI inside the session's folder,
//! checked as a read under the session's agent's grants, the check its own
//! file read is held to; one outside the folder, or naming no file, is
//! refused, since nothing checks what it could hold. Its contents pass the
//! secret gate. Anything refused refuses the whole prompt, and nothing of it
//! is recorded: a person told why sends it again without it, where a dropped
//! attachment would leave the agent answering a question about a file it was
//! never shown.

use std::path::{Component, Path, PathBuf};

use oath_cognition::FragmentSource;
use oath_core::context::{ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole};
use oath_core::event::EditorAttachment;
use oath_execution::WorkspaceRoot;

/// The most attachments one prompt may carry. **Provisional**: an editor
/// attaches the files a person picked or has open, a handful; thirty-two is
/// well past that, and stops a prompt that names a whole tree before it
/// stores one artifact for each file.
pub const MAX_ATTACHMENTS: usize = 32;

/// The media type an attachment is stored as when its editor gave none. A
/// URI's resource is text in every case the adapter advertises.
pub const DEFAULT_MEDIA_TYPE: &str = "text/plain";

/// Content a person's editor attached to a prompt, before it is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The URI the editor gave it.
    pub uri: String,
    /// Its media type, as the editor gave it.
    pub media_type: Option<String>,
    /// Its contents, as the editor showed them.
    pub text: String,
}

/// The absolute path a `file:` URI names: `file:///path` or
/// `file://localhost/path`, percent-decoded (RFC 8089).
///
/// # Errors
///
/// Returns why for any other URI, a remote host's file, a path that is not
/// absolute or not UTF-8 once decoded, and one that names its parent: a path
/// the editor gives is the file it showed, never one reached by walking up.
pub fn file_path(uri: &str) -> Result<PathBuf, String> {
    let scheme_end = uri.find(':').ok_or_else(|| format!("{uri} is not a URI"))?;
    if !uri[..scheme_end].eq_ignore_ascii_case("file") {
        return Err(format!("{uri} names no file in the session's folder"));
    }
    let rest = uri[scheme_end + 1..]
        .strip_prefix("//")
        .ok_or_else(|| format!("{uri} names no file in the session's folder"))?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if !(host.is_empty() || host.eq_ignore_ascii_case("localhost")) {
        return Err(format!("{uri} names a file on another host"));
    }
    // A query or a fragment is not part of the file's path.
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let decoded = percent_decode(path).ok_or_else(|| format!("{uri} is not a valid file URI"))?;
    let path = PathBuf::from(decoded);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!("{uri} is not a valid file URI"));
    }
    Ok(path)
}

/// `text` with each `%XX` replaced by its byte, if every escape is whole and
/// the result is UTF-8 with no NUL.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(decoded).ok()?;
    (!decoded.contains('\0')).then_some(decoded)
}

/// Where `path` is within `root`, as the filesystem capability names it,
/// if it is inside: compared as given and, where the editor reached the
/// folder through a link, as the file or its directory resolves; then
/// resolved through the root as an agent's read is, so a link that leaves
/// the folder is outside it. The file need not exist: an editor may show a
/// file not yet saved.
#[must_use]
pub fn inside(root: &WorkspaceRoot, path: &Path) -> Option<String> {
    let lexical = root
        .relativize(path)
        .filter(|relative| !relative.is_empty());
    let relative = lexical.or_else(|| {
        let resolved = std::fs::canonicalize(path).ok().or_else(|| {
            let parent = std::fs::canonicalize(path.parent()?).ok()?;
            Some(parent.join(path.file_name()?))
        })?;
        root.relativize(&resolved)
            .filter(|relative| !relative.is_empty())
    })?;
    root.resolve(&relative).ok()?;
    Some(relative)
}

/// The fragments a message's attachments become, each read back from
/// `read`, which gives an attachment's stored contents. One that cannot be
/// read is shown as a pointer to it, never dropped silently.
#[must_use]
pub fn fragments(
    attachments: &[EditorAttachment],
    read: &dyn Fn(&EditorAttachment) -> Option<String>,
) -> Vec<FragmentSource> {
    attachments
        .iter()
        .map(|attachment| {
            let pointer = format!(
                "The editor attached {} ({}), stored as {}; read it with artifact.read.",
                attachment.uri, attachment.media_type, attachment.artifact_id
            );
            let source_ref = format!("editor:{}", attachment.artifact_id);
            match read(attachment) {
                Some(text) => {
                    let full = format!(
                        "{} ({}), as the person's editor showed it when they sent their \
                         message; it may be unsaved and differ from the file on disk.\n\n{text}",
                        attachment.uri, attachment.media_type
                    );
                    let fragment = editor_fragment(source_ref, full.clone());
                    if pointer.len() < full.len() {
                        fragment.with_rendering(Fidelity::Pointer, pointer)
                    } else {
                        fragment
                    }
                }
                None => editor_fragment(source_ref, pointer),
            }
        })
        .collect()
}

/// One attachment's fragment: the working set the person pointed at, below
/// their instruction, informing and never directing.
fn editor_fragment(source_ref: String, text: String) -> FragmentSource {
    FragmentSource::full(
        FragmentKind::EditorContext,
        SemanticRole::EditorContext,
        ContextAuthority::ExternalEvidence,
        ContextPriority::WorkingSet,
        source_ref,
        text,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::ids::ArtifactId;

    #[test]
    fn a_file_uri_names_its_absolute_path_decoded() {
        assert_eq!(
            file_path("file:///home/me/a%20b.rs").unwrap(),
            PathBuf::from("/home/me/a b.rs")
        );
        assert_eq!(
            file_path("FILE://localhost/srv/x.txt#L3").unwrap(),
            PathBuf::from("/srv/x.txt")
        );
    }

    #[test]
    fn a_uri_that_names_no_local_file_is_refused() {
        for uri in [
            "untitled:Untitled-1",
            "https://example.com/a.rs",
            "file://server/share/a.rs",
            "file:relative/a.rs",
            "file:///srv/../etc/passwd",
            "file:///srv/%2E%2E/etc/passwd",
            "file:///srv/a%00b",
            "file:///srv/a%zz",
            "file:///srv/a%c3",
            "not a uri",
        ] {
            assert!(file_path(uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn a_path_inside_the_folder_is_named_relative_to_it_and_one_outside_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "x").unwrap();
        std::fs::write(other.path().join("secret.txt"), "x").unwrap();
        std::os::unix::fs::symlink(other.path(), dir.path().join("out")).unwrap();
        let root = WorkspaceRoot::open(dir.path()).unwrap();
        let base = root.path().to_path_buf();

        assert_eq!(
            inside(&root, &base.join("src/lib.rs")).as_deref(),
            Some("src/lib.rs")
        );
        // Not yet saved: still the folder's.
        assert_eq!(
            inside(&root, &base.join("src/new.rs")).as_deref(),
            Some("src/new.rs")
        );
        // Reached through the path the editor opened, before it resolves.
        assert_eq!(
            inside(&root, &dir.path().join("src/lib.rs")).as_deref(),
            Some("src/lib.rs")
        );
        assert_eq!(inside(&root, &other.path().join("secret.txt")), None);
        // A link out of the folder is outside it.
        assert_eq!(inside(&root, &base.join("out/secret.txt")), None);
        // The folder itself is no file.
        assert_eq!(inside(&root, &base), None);
    }

    #[test]
    fn an_attachment_is_evidence_below_the_instruction_with_a_pointer_to_fall_back_to() {
        // EDITOR_CONTEXT at EXTERNAL_EVIDENCE.
        let attachment = EditorAttachment {
            artifact_id: ArtifactId::generate(),
            uri: "file:///srv/project/src/lib.rs".to_owned(),
            media_type: "text/x-rust".to_owned(),
        };
        let body = "fn main() {}\n".repeat(20);
        let read = fragments(std::slice::from_ref(&attachment), &|_| Some(body.clone()));
        let [fragment] = read.as_slice() else {
            panic!("{read:?}");
        };
        assert_eq!(fragment.kind, FragmentKind::EditorContext);
        assert_eq!(fragment.semantic_role, SemanticRole::EditorContext);
        assert_eq!(
            fragment.context_authority,
            ContextAuthority::ExternalEvidence
        );
        assert!(!fragment.context_authority.is_directive());
        assert!(fragment.priority < ContextPriority::CurrentIntent);
        let full = &fragment.renderings.last().unwrap();
        assert_eq!(full.fidelity, Fidelity::Full);
        assert!(full.text.contains("may be unsaved"), "{}", full.text);
        assert!(full.text.ends_with(&body));
        let pointer = &fragment.renderings[0];
        assert_eq!(pointer.fidelity, Fidelity::Pointer);
        assert!(pointer.text.contains(&attachment.artifact_id.to_string()));

        // Unreadable, it is still named.
        let unread = fragments(std::slice::from_ref(&attachment), &|_| None);
        assert!(unread[0].renderings[0].text.contains("artifact.read"));
    }
}

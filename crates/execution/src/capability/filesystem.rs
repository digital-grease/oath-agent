//! Reading, searching, and patching workspace files.
//!
//! The design puts `inspect.file`, `inspect.search`, and `patch` in the first
//! batch to implement. Give their shapes, the capability each operation actually
//! needs — which is why a create, a write, a delete, and a rename are four
//! different authority questions here rather than one blanket "the agent may
//! edit files".
//!
//! Every method authorizes before it touches anything, so the Python SDK
//! reaching the same methods later inherits the same checks rather than needing
//! its own.
//!
//! # What does not do
//!
//! This capability works on the directory it is given. A session's is its
//! root, the [`oath_core::workspace::WorkspaceMode::LiveRw`] view, so a write
//! lands in the user's directory. The design requires a reviewable
//! [`oath_core::workspace::WorkspaceChangeSet`] for an *isolated* workspace,
//! built the views and change sets (`crate::isolation`); a session working in a
//! view arrives with the child agents that are given one.
//!
//! A patch's result carries `workspace_revision`: the workspace's revision after
//! the patch, its whole content manifest's digest, which costs a scan of the
//! workspace per patch. A scan that fails leaves it absent; the patch is done
//! either way.

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use oath_core::artifact::ArtifactKind;
use oath_core::capability::{Capability, ResourceScope};
use oath_core::event::DispatchedFile;
use oath_core::ids::ArtifactId;
use oath_store::artifact::ArtifactStore;
use serde::{Deserialize, Serialize};

use super::diff::{self, LineRange};
use super::dispatch::{DispatchMark, Unjournaled};
use super::{Authorization, CapabilityContext, content_hash, glob};
use crate::broker::CapabilityBroker;
use crate::error::{CapabilityError, CapabilityResult};
use crate::workspace::WorkspaceRoot;

/// The largest file this build will read into memory.
///
/// **Provisional.** Only that "the host should avoid returning unnecessarily
/// large content". 8 MiB is far above any source file and far below anything
/// that would exhaust a session worker, and it exists so that a path pointing
/// at a disk image is a typed error rather than an allocation.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// The most lines one `inspect.file` returns when no range is asked for.
///
/// **Provisional**, for the same reason: enough to read a whole ordinary source
/// file, bounded so a generated one does not fill a context window.
pub const DEFAULT_LINE_LIMIT: u64 = 400;

/// The most lines one `inspect.file` returns however the range is written.
///
/// **Provisional.** [`DEFAULT_LINE_LIMIT`] is what a caller gets by not asking;
/// this is the ceiling on what asking can obtain. They are separate numbers
/// because the first is a courtesy and the second is a bound: a request is
/// model-controlled input, and a limit only a default enforces is not a limit.
pub const MAX_LINE_WINDOW: u64 = 4_000;

/// The most hits one `inspect.search` returns.
///
/// **Provisional.**
pub const DEFAULT_SEARCH_LIMIT: usize = 100;

/// The most files one `inspect.search` opens.
///
/// **Provisional.** A bound on work rather than on results: a search over a
/// large tree must terminate even when nothing matches.
pub const MAX_SEARCHED_FILES: usize = 20_000;

/// One line of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLine {
    /// One-based line number.
    pub number: u64,
    /// The line, without its terminator.
    pub text: String,
}

/// A whole text file read to be sent beyond the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileText {
    /// Its workspace-relative path, as named.
    pub path: String,
    /// Its text.
    pub text: String,
    /// Its content hash, as a read reports it.
    pub content_hash: String,
}

/// What `inspect.file` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContent {
    /// The workspace-relative path.
    pub path: String,
    /// The whole file's content hash, for use as a patch precondition.
    pub content_hash: String,
    /// How many lines the file has.
    pub total_lines: u64,
    /// The lines returned.
    pub lines: Vec<FileLine>,
    /// Whether lines were withheld.
    pub truncated: bool,
}

/// A request to read a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadRequest {
    /// The workspace-relative path.
    pub path: String,
    /// The first line to return, one-based. Defaults to the start.
    pub first_line: Option<u64>,
    /// The last line to return, one-based and inclusive.
    pub last_line: Option<u64>,
}

/// A request to search the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    /// The literal substring to look for.
    ///
    /// Literal rather than a regular expression: a regex engine is a dependency
    /// and an unbounded-backtracking risk, example is a query, not a pattern.
    /// later work may add one deliberately.
    pub query: String,
    /// The workspace-relative directory to search under. Defaults to the root.
    pub root: Option<String>,
    /// A glob the path must match, e.g. `**/*.rs` (see [`super::glob`]).
    pub glob: Option<String>,
    /// The most hits to return.
    pub limit: Option<usize>,
}

/// One search hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    /// The workspace-relative path.
    pub path: String,
    /// One-based line number.
    pub line_number: u64,
    /// The matching line.
    pub text: String,
}

/// What `inspect.search` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResults {
    /// The hits, in path then line order.
    pub hits: Vec<SearchHit>,
    /// Whether the limit stopped the search early.
    pub truncated: bool,
    /// How many files were examined.
    pub files_searched: u64,
    /// Every file a hit was reported in, with its content hash when it was
    /// searched, so the observation can be found stale when any of them
    /// changes. Read anyway to search.
    #[serde(default)]
    pub files: Vec<oath_core::context::SourceFile>,
}

/// One mutation within a patch.
///
/// The operation list. Line numbers are one-based and inclusive, matching what
/// `inspect.file` returned, so a caller never has to convert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "op")]
pub enum PatchOperation {
    /// Create the file with this content. Fails if it already exists.
    CreateFile {
        /// The whole content.
        content: String,
    },
    /// Replace lines `first_line..=last_line`.
    ReplaceRange {
        /// First line replaced, one-based.
        first_line: u64,
        /// Last line replaced, one-based and inclusive.
        last_line: u64,
        /// What to put there. May be empty, which deletes the range.
        content: String,
    },
    /// Insert before `before_line`. `before_line` one past the end appends.
    Insert {
        /// The line the new content is placed before, one-based.
        before_line: u64,
        /// What to insert.
        content: String,
    },
    /// Delete lines `first_line..=last_line`.
    Delete {
        /// First line deleted, one-based.
        first_line: u64,
        /// Last line deleted, one-based and inclusive.
        last_line: u64,
    },
    /// Delete the file.
    DeleteFile,
    /// Move the file to another workspace-relative path.
    Rename {
        /// The destination.
        to: String,
    },
}

/// A request to mutate one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchRequest {
    /// The workspace-relative path.
    pub path: String,
    /// The hash the caller last saw.
    ///
    /// "Hash/precondition support prevents stale writes", for stale-state
    /// protection where practical. Optional because creating a file has nothing
    /// to be stale against; supplying it for an existing file is how a caller
    /// avoids overwriting a change it did not see.
    pub expected_hash: Option<String>,
    /// The mutations, applied in order.
    pub operations: Vec<PatchOperation>,
}

/// What `patch` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchOutcome {
    /// The path after the patch, which a rename changes.
    pub path: String,
    /// The new content hash, absent when the file was deleted.
    pub new_hash: Option<String>,
    /// The runs of the new file that differ from the old one.
    pub changed_ranges: Vec<LineRange>,
    /// The unified diff, stored so it never travels inline.
    pub diff_artifact_id: Option<ArtifactId>,
    /// The workspace's revision after the patch: the digest of its content
    /// manifest, absent when it could not be read.
    pub workspace_revision: Option<String>,
}

/// Reading and writing workspace files, behind the broker.
#[async_trait]
/// Each call has two forms. The two-step form authorizes first and returns an
/// [`Authorization`], and the effect then requires it, so the runtime can
/// journal `operation.authorized` in between. The one-step form does both, and
/// is what every other caller uses. Either way authority is decided here, once.
pub trait FilesystemCapability: Send + Sync + std::fmt::Debug {
    /// Authorize reading or searching.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses.
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize every capability a patch's operations need.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for a patch with no
    /// operations, and [`CapabilityError::Denied`] if authority refuses any
    /// capability, before anything is read or written.
    fn authorize_patch(
        &self,
        context: &CapabilityContext,
        request: &PatchRequest,
    ) -> CapabilityResult<Authorization>;

    /// Read part or all of a file, under an authorization, which the call
    /// consumes.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does not
    /// cover reading, and the path and IO variants otherwise.
    async fn read_authorized(
        &self,
        authorization: Authorization,
        request: &ReadRequest,
    ) -> CapabilityResult<FileContent>;

    /// Find lines containing a literal query, under an authorization.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::read_authorized`].
    async fn search_authorized(
        &self,
        authorization: Authorization,
        request: &SearchRequest,
    ) -> CapabilityResult<SearchResults>;

    /// Apply a patch to one file, under an authorization, marking it
    /// dispatched through `mark` once its result is computed and before its
    /// first file is written, with each file's digest before and after
    /// (item 3) and the file its write reaches through the root's links, its
    /// target.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does not
    /// cover every operation, [`CapabilityError::StaleRevision`] when the
    /// precondition does not hold and [`CapabilityError::PatchConflict`] when an
    /// operation cannot be applied, in every case without having written
    /// anything, and the mark's own error, also before anything is written.
    async fn patch_authorized(
        &self,
        authorization: Authorization,
        request: &PatchRequest,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<PatchOutcome>;

    /// Read the whole of a text file to send it beyond the host, under an
    /// authorization covering reading: refused for a protected path, named
    /// or reached through a link, as well as anything a read refuses, and for a
    /// file larger than `max_bytes`. Reading in the workspace is not refused a
    /// protected path; sending one away is.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does
    /// not cover reading, [`CapabilityError::ProtectedPath`] for a protected
    /// path, [`CapabilityError::UnsupportedOperation`] for a file too large
    /// or not UTF-8 text, and the path and IO variants otherwise.
    fn read_to_send(
        &self,
        authorization: &Authorization,
        path: &str,
        max_bytes: u64,
    ) -> CapabilityResult<FileText> {
        let _ = (authorization, path, max_bytes);
        Err(CapabilityError::UnsupportedOperation {
            detail: "this filesystem sends no file away".to_owned(),
        })
    }

    /// The current content hash of a workspace-relative `path`, the hash a
    /// read of it would report, or `None` when it no longer exists or cannot
    /// be read.
    ///
    /// Host side and unauthorized, because it discloses nothing: it reads to
    /// hash and returns only the hash, so the host can tell a fragment built
    /// from the file stale. A capability that cannot say answers `None`, which
    /// a caller reads as stale.
    fn current_hash(&self, path: &str) -> Option<String> {
        let _ = path;
        None
    }

    /// Read part or all of a file.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses, and the path
    /// and IO variants otherwise.
    async fn read(
        &self,
        context: &CapabilityContext,
        request: &ReadRequest,
    ) -> CapabilityResult<FileContent> {
        let authorization = self.authorize_read(context)?;
        self.read_authorized(authorization, request).await
    }

    /// Find lines containing a literal query.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::read`].
    async fn search(
        &self,
        context: &CapabilityContext,
        request: &SearchRequest,
    ) -> CapabilityResult<SearchResults> {
        let authorization = self.authorize_read(context)?;
        self.search_authorized(authorization, request).await
    }

    /// Apply a patch to one file.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::authorize_patch`] and
    /// [`FilesystemCapability::patch_authorized`].
    async fn patch(
        &self,
        context: &CapabilityContext,
        request: &PatchRequest,
    ) -> CapabilityResult<PatchOutcome> {
        let authorization = self.authorize_patch(context, request)?;
        self.patch_authorized(authorization, request, &mut Unjournaled)
            .await
    }
}

/// The local-filesystem implementation.
#[derive(Debug)]
pub struct LocalFilesystem {
    root: WorkspaceRoot,
    broker: Arc<dyn CapabilityBroker>,
    artifacts: Arc<dyn ArtifactStore>,
    /// The view `root` is, when it is a child's: its requests name the view,
    /// so they are answered only by grants over it or over the workspace it
    /// was made.
    view: Option<oath_core::ids::WorkspaceId>,
    /// The paths its root's policy files classify as protected, a write to
    /// which needs `workspace.protected_path_write` naming it.
    classified: crate::protected::ClassifiedPaths,
}

impl LocalFilesystem {
    /// Build a filesystem capability over `root`.
    #[must_use]
    pub fn new(
        root: WorkspaceRoot,
        broker: Arc<dyn CapabilityBroker>,
        artifacts: Arc<dyn ArtifactStore>,
    ) -> Self {
        Self {
            root,
            broker,
            artifacts,
            view: None,
            classified: crate::protected::ClassifiedPaths::none(),
        }
    }

    /// The same capability, a write to a path `classified` names needing
    /// `workspace.protected_path_write` naming it, besides the write's own
    /// capability.
    #[must_use]
    pub fn with_classified(mut self, classified: crate::protected::ClassifiedPaths) -> Self {
        self.classified = classified;
        self
    }

    /// The classified paths `request` writes, each as named and as it
    /// resolves through a link inside the root: its own path and every
    /// rename's destination. Each needs `workspace.protected_path_write`
    /// naming it.
    fn classified_targets(&self, request: &PatchRequest) -> Vec<String> {
        let mut named = vec![request.path.clone()];
        for operation in &request.operations {
            if let PatchOperation::Rename { to } = operation {
                named.push(to.clone());
            }
        }
        let mut targets: Vec<String> = Vec::new();
        for path in named {
            let resolved = self
                .root
                .resolve(&path)
                .ok()
                .and_then(|resolved| self.root.relativize(&resolved));
            for candidate in std::iter::once(path).chain(resolved) {
                let candidate = candidate.trim_start_matches("./").to_owned();
                if self.classified.classifies(&candidate) && !targets.contains(&candidate) {
                    targets.push(candidate);
                }
            }
        }
        targets
    }

    /// The same capability over a child's view: `root` is the view's
    /// directory, and every authorization it asks for names the view.
    #[must_use]
    pub const fn in_view(mut self, view: oath_core::ids::WorkspaceId) -> Self {
        self.view = Some(view);
        self
    }

    /// `context`, naming this capability's view when it has one.
    fn scoped(&self, context: &CapabilityContext) -> CapabilityContext {
        match self.view {
            Some(workspace_id) => CapabilityContext {
                workspace_id,
                ..*context
            },
            None => *context,
        }
    }

    /// The workspace this operates over.
    #[must_use]
    pub fn root(&self) -> &WorkspaceRoot {
        &self.root
    }

    /// Read a regular file as text.
    ///
    /// The file is opened without blocking and the opened handle's own type
    /// is checked, so a FIFO, a socket or a device an agent put in place of a
    /// file is refused rather than read: reading a FIFO with no writer blocks
    /// forever, and the host reads to hash before every compilation. Checking
    /// the handle rather than the path leaves no window to swap the file
    /// between the check and the read, and the read is bounded whatever the
    /// file's metadata claimed.
    fn read_text(&self, resolved: &Path, path: &str) -> CapabilityResult<String> {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let io = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::NotFound => CapabilityError::PathNotFound {
                path: path.to_owned(),
            },
            _ => CapabilityError::Io {
                path: path.to_owned(),
                source: e,
            },
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(resolved)
            .map_err(io)?;
        let metadata = file.metadata().map_err(io)?;
        if metadata.is_dir() {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("{path} is a directory"),
            });
        }
        if !metadata.is_file() {
            return Err(CapabilityError::UnsupportedOperation {
                detail: format!("{path} is not a regular file"),
            });
        }
        if metadata.len() > MAX_FILE_BYTES {
            return Err(CapabilityError::UnsupportedOperation {
                detail: format!(
                    "{path} is {} bytes, above the {MAX_FILE_BYTES}-byte read limit",
                    metadata.len()
                ),
            });
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(CapabilityError::UnsupportedOperation {
                detail: format!("{path} grew past the {MAX_FILE_BYTES}-byte read limit"),
            });
        }
        String::from_utf8(bytes).map_err(|_| CapabilityError::UnsupportedOperation {
            detail: format!("{path} is not UTF-8 text"),
        })
    }
}

/// Split `text` into lines, discarding the terminators.
fn split_lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

/// The line terminator a file already uses.
///
/// A patch changes the lines it names. Rewriting every other line's ending as a
/// side effect is a change nobody asked for, it makes the diff useless, and on a
/// checkout with `core.autocrlf` it is a whole-file conflict — so the ending is
/// detected and preserved rather than normalised to `\n`.
fn line_ending(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

/// Rejoin lines, always terminating the last one.
///
/// A file whose final line lacks a terminator is rewritten with one. That is a
/// deliberate normalization rather than an oversight: every subsequent line
/// operation then addresses a stable set of lines, and the alternative is
/// carrying a "did it end with a newline" flag through every operation for the
/// sake of preserving a property most tooling removes anyway.
fn join_lines(lines: &[String], ending: &str) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join(ending);
    out.push_str(ending);
    out
}

/// Apply one operation to a line vector.
fn apply(lines: &mut Vec<String>, operation: &PatchOperation, path: &str) -> CapabilityResult<()> {
    let conflict = |detail: String| CapabilityError::PatchConflict {
        path: path.to_owned(),
        detail,
    };
    match operation {
        PatchOperation::CreateFile { content } => {
            *lines = split_lines(content);
            Ok(())
        }
        PatchOperation::ReplaceRange {
            first_line,
            last_line,
            content,
        } => {
            let (first, last) = bounds(*first_line, *last_line, lines.len(), &conflict)?;
            lines.splice(first..=last, split_lines(content));
            Ok(())
        }
        PatchOperation::Delete {
            first_line,
            last_line,
        } => {
            let (first, last) = bounds(*first_line, *last_line, lines.len(), &conflict)?;
            lines.drain(first..=last);
            Ok(())
        }
        PatchOperation::Insert {
            before_line,
            content,
        } => {
            if *before_line < 1 {
                return Err(conflict("line numbers are one-based".to_owned()));
            }
            let at = (*before_line - 1) as usize;
            if at > lines.len() {
                return Err(conflict(format!(
                    "cannot insert before line {before_line}: the file has {} lines",
                    lines.len()
                )));
            }
            lines.splice(at..at, split_lines(content));
            Ok(())
        }
        // Handled by the caller: they change which file exists, not its content.
        PatchOperation::DeleteFile | PatchOperation::Rename { .. } => Ok(()),
    }
}

fn bounds(
    first_line: u64,
    last_line: u64,
    len: usize,
    conflict: &dyn Fn(String) -> CapabilityError,
) -> CapabilityResult<(usize, usize)> {
    if first_line < 1 {
        return Err(conflict("line numbers are one-based".to_owned()));
    }
    if last_line < first_line {
        return Err(conflict(format!(
            "line {last_line} is before line {first_line}"
        )));
    }
    if last_line as usize > len {
        return Err(conflict(format!(
            "line {last_line} is past the end of a {len}-line file"
        )));
    }
    Ok(((first_line - 1) as usize, (last_line - 1) as usize))
}

#[async_trait]
impl FilesystemCapability for LocalFilesystem {
    fn current_hash(&self, path: &str) -> Option<String> {
        let resolved = self.root.resolve(path).ok()?;
        let text = self.read_text(&resolved, path).ok()?;
        Some(content_hash(text.as_bytes()))
    }

    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        self.scoped(context)
            .authorize_all(self.broker.as_ref(), &[read_capability()])
    }

    fn authorize_patch(
        &self,
        context: &CapabilityContext,
        request: &PatchRequest,
    ) -> CapabilityResult<Authorization> {
        if request.operations.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "a patch with no operations changes nothing".to_owned(),
            });
        }
        // A path a policy classifies needs `workspace.protected_path_write`
        // naming it, which the host's built-in rule asks the person about.
        // Asked first, as the doubtful one, so a one-use grant for the write is
        // not spent on a call the question stops.
        let context = self.scoped(context);
        let mut protected: Option<Authorization> = None;
        for target in self.classified_targets(request) {
            let Some(scope) = ResourceScope::workspace_path(context.workspace_id, &target) else {
                return Err(CapabilityError::PathOutsideWorkspace { path: target });
            };
            let authorized = context.authorize_scoped(
                self.broker.as_ref(),
                &crate::protected::protected_path_write(),
                scope,
            )?;
            protected = Some(match protected {
                Some(earlier) => earlier.joined(authorized)?,
                None => authorized,
            });
        }
        // Every capability the operation list needs, checked before anything is
        // read and long before anything is written. A patch that would be
        // refused half way through is refused before it starts.
        let authorized = context.authorize_all(
            self.broker.as_ref(),
            &required_capabilities(&request.operations),
        )?;
        match protected {
            Some(protected) => authorized.joined(protected),
            None => Ok(authorized),
        }
    }

    fn read_to_send(
        &self,
        authorization: &Authorization,
        path: &str,
        max_bytes: u64,
    ) -> CapabilityResult<FileText> {
        authorization.require(&[read_capability()])?;
        if WorkspaceRoot::is_protected(path) || self.resolves_protected(path)? {
            return Err(CapabilityError::ProtectedPath {
                path: path.to_owned(),
            });
        }
        let resolved = self.root.resolve(path)?;
        let text = self.read_text(&resolved, path)?;
        if text.len() as u64 > max_bytes {
            return Err(CapabilityError::UnsupportedOperation {
                detail: format!(
                    "{path} is {} bytes, above the {max_bytes} bytes a file sent away may be",
                    text.len()
                ),
            });
        }
        Ok(FileText {
            path: path.to_owned(),
            content_hash: content_hash(text.as_bytes()),
            text,
        })
    }

    async fn read_authorized(
        &self,
        authorization: Authorization,
        request: &ReadRequest,
    ) -> CapabilityResult<FileContent> {
        authorization.require(&[read_capability()])?;
        let resolved = self.root.resolve(&request.path)?;
        let text = self.read_text(&resolved, &request.path)?;
        let all = split_lines(&text);
        let total_lines = all.len() as u64;

        let first = request.first_line.unwrap_or(1).max(1);
        if let (Some(first_line), Some(last_line)) = (request.first_line, request.last_line)
            && last_line < first_line
        {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("line {last_line} is before line {first_line}"),
            });
        }
        // `last_line` is clamped by the window as well as by the file, so asking
        // for a range does not bypass the bound that applies when no range is
        // asked for. Without it a caller could materialise every line of an
        // eight-megabyte file to be shown a two-kilobyte observation.
        let last = request
            .last_line
            .unwrap_or_else(|| first.saturating_add(DEFAULT_LINE_LIMIT - 1))
            .min(first.saturating_add(MAX_LINE_WINDOW - 1))
            .min(total_lines);

        let mut lines = Vec::new();
        if first <= total_lines {
            for (offset, line) in all[(first - 1) as usize..=(last.max(first) - 1) as usize]
                .iter()
                .enumerate()
            {
                lines.push(FileLine {
                    number: first + offset as u64,
                    text: line.clone(),
                });
            }
        }

        Ok(FileContent {
            path: request.path.clone(),
            content_hash: content_hash(text.as_bytes()),
            total_lines,
            truncated: last < total_lines || first > 1,
            lines,
        })
    }

    async fn search_authorized(
        &self,
        authorization: Authorization,
        request: &SearchRequest,
    ) -> CapabilityResult<SearchResults> {
        authorization.require(&[read_capability()])?;
        if request.query.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "an empty query matches everything and helps nobody".to_owned(),
            });
        }
        let start = match &request.root {
            Some(relative) => self.root.resolve(relative)?,
            None => self.root.path().to_path_buf(),
        };
        let limit = request.limit.unwrap_or(DEFAULT_SEARCH_LIMIT);

        let mut hits = Vec::new();
        let mut files = Vec::new();
        let mut truncated = false;
        let mut files_searched = 0u64;
        // Explicit stack rather than recursion: directory depth is workspace
        // content, and content must not decide how deep the process recurses.
        let mut stack = vec![start];
        while let Some(directory) = stack.pop() {
            let entries = match std::fs::read_dir(&directory) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            // Sorted so two runs over the same tree return the same hits in the
            // same order, which is what makes a search assertion stable.
            paths.sort();
            for path in paths {
                // Containment is checked on this route too. `relativize` is a
                // textual `strip_prefix`, and `is_dir` follows symlinks, so
                // walking without this check let a symlinked directory carry the
                // search out of the workspace and report the hit under a
                // workspace-relative path that was a fiction.
                let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if metadata.file_type().is_symlink() {
                    match path.canonicalize() {
                        Ok(target) if target.starts_with(self.root.path()) => {}
                        // Outside the root, or dangling. Either way not ours.
                        _ => continue,
                    }
                }
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let Some(relative) = self.root.relativize(&path) else {
                    continue;
                };
                // The work bound is charged before the glob is evaluated, not
                // after. Testing the pattern first meant a pathological glob
                // could burn unbounded time while `files_searched` stayed at
                // zero, so the bound never applied to the work it names.
                if files_searched as usize >= MAX_SEARCHED_FILES {
                    truncated = true;
                    break;
                }
                files_searched += 1;
                if let Some(pattern) = &request.glob
                    && !glob::matches(pattern, &relative)
                {
                    continue;
                }
                let Ok(text) = self.read_text(&path, &relative) else {
                    continue;
                };
                let hits_before = hits.len();
                for (index, line) in text.lines().enumerate() {
                    if !line.contains(&request.query) {
                        continue;
                    }
                    if hits.len() >= limit {
                        truncated = true;
                        break;
                    }
                    hits.push(SearchHit {
                        path: relative.clone(),
                        line_number: index as u64 + 1,
                        text: line.to_owned(),
                    });
                }
                if hits.len() > hits_before {
                    files.push(oath_core::context::SourceFile {
                        path: relative.clone(),
                        content_hash: content_hash(text.as_bytes()),
                    });
                }
                if truncated {
                    break;
                }
            }
            if truncated {
                break;
            }
        }
        hits.sort_by(|a, b| (&a.path, a.line_number).cmp(&(&b.path, b.line_number)));

        files.sort();
        Ok(SearchResults {
            hits,
            truncated,
            files_searched,
            files,
        })
    }

    async fn patch_authorized(
        &self,
        authorization: Authorization,
        request: &PatchRequest,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<PatchOutcome> {
        if request.operations.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "a patch with no operations changes nothing".to_owned(),
            });
        }
        authorization.require(&required_capabilities(&request.operations))?;
        // A path classified now, whatever it was when the call was
        // authorized, is written only under `workspace.protected_path_write`.
        if !self.classified_targets(request).is_empty() {
            authorization.require(&[crate::protected::protected_path_write()])?;
        }

        // Write access to source files does not imply `.git` mutation, and
        // nothing writes a project's `.oath`. Checked after authorization and
        // before anything is touched, and checked on the destination too — a
        // rename is a write wherever it lands. Each is checked as named and
        // again as resolved, so a link inside the root that leads into either
        // is refused too.
        if WorkspaceRoot::is_protected(&request.path) {
            return Err(CapabilityError::ProtectedPath {
                path: request.path.clone(),
            });
        }
        for operation in &request.operations {
            if let PatchOperation::Rename { to } = operation
                && (WorkspaceRoot::is_protected(to)
                    || self.resolves_protected(to)?
                    || self.writes_repository(to)?)
            {
                return Err(CapabilityError::ProtectedPath { path: to.clone() });
            }
        }

        let resolved = self.root.resolve(&request.path)?;
        if self.resolves_protected(&request.path)? || self.writes_repository(&request.path)? {
            return Err(CapabilityError::ProtectedPath {
                path: request.path.clone(),
            });
        }
        let creating = request
            .operations
            .iter()
            .any(|op| matches!(op, PatchOperation::CreateFile { .. }));
        let exists = resolved.exists();

        if creating && exists {
            return Err(CapabilityError::PatchConflict {
                path: request.path.clone(),
                detail: "the file already exists".to_owned(),
            });
        }
        let before = if exists {
            self.read_text(&resolved, &request.path)?
        } else if creating {
            String::new()
        } else {
            return Err(CapabilityError::PathNotFound {
                path: request.path.clone(),
            });
        };

        if let Some(expected) = &request.expected_hash {
            let actual = content_hash(before.as_bytes());
            if &actual != expected {
                return Err(CapabilityError::StaleRevision {
                    path: request.path.clone(),
                    expected_hash: expected.clone(),
                    current_hash: actual,
                });
            }
        }

        // Everything is computed in memory first, so a rejected operation leaves
        // the file exactly as it was rather than half rewritten.
        let mut lines = split_lines(&before);
        let mut destination = request.path.clone();
        let mut deleted = false;
        for operation in &request.operations {
            apply(&mut lines, operation, &request.path)?;
            match operation {
                PatchOperation::DeleteFile => deleted = true,
                PatchOperation::Rename { to } => {
                    let target = self.root.resolve(to)?;
                    // A rename that lands on an existing file would destroy it,
                    // which is a write and a delete wearing a rename's authority.
                    // The design separates the three, and `CreateFile` above
                    // refuses to clobber for the same reason — this is that guard
                    // on the other path.
                    if target.exists() {
                        return Err(CapabilityError::PatchConflict {
                            path: to.clone(),
                            detail: "the destination already exists; renaming onto it \
                                     would destroy content that rename authority does \
                                     not cover"
                                .to_owned(),
                        });
                    }
                    destination = to.clone();
                }
                _ => {}
            }
        }

        let before_hash = exists.then(|| content_hash(before.as_bytes()));
        if deleted {
            // Nothing is written before the mark. Removing a name unlinks that
            // name alone, whatever else links its file.
            mark.dispatched(vec![DispatchedFile {
                path: request.path.clone(),
                before: before_hash,
                after: None,
                target: self.reached(&resolved, false),
            }])?;
            std::fs::remove_file(&resolved).map_err(|e| CapabilityError::Io {
                path: request.path.clone(),
                source: e,
            })?;
            let diff = diff::unified(&request.path, &before, "");
            return Ok(PatchOutcome {
                path: request.path.clone(),
                new_hash: None,
                changed_ranges: Vec::new(),
                diff_artifact_id: self.store_diff(&diff)?,
                workspace_revision: self.workspace_revision(),
            });
        }

        let after = join_lines(&lines, line_ending(&before));
        let after_hash = content_hash(after.as_bytes());
        let target = self.root.resolve(&destination)?;
        // What the patch will leave, file by file, so the next host can tell
        // from the files alone whether it was applied: a rename names the file
        // it empties and the one it fills. Each names the file its write
        // reaches through the folder's links, its target: a rename's
        // destination is a file it makes, and only a file that existed is
        // written in place.
        let files = if target != resolved && exists {
            vec![
                DispatchedFile {
                    path: request.path.clone(),
                    before: before_hash,
                    after: None,
                    target: self.reached(&resolved, false),
                },
                DispatchedFile {
                    path: destination.clone(),
                    before: None,
                    after: Some(after_hash.clone()),
                    target: self.reached(&target, false),
                },
            ]
        } else {
            vec![DispatchedFile {
                path: destination.clone(),
                before: before_hash,
                after: Some(after_hash.clone()),
                target: self.reached(&target, exists),
            }]
        };
        mark.dispatched(files)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| CapabilityError::Io {
                path: destination.clone(),
                source: e,
            })?;
        }
        std::fs::write(&target, after.as_bytes()).map_err(|e| CapabilityError::Io {
            path: destination.clone(),
            source: e,
        })?;
        // Written, and the outcome not yet recorded.
        oath_core::failpoint!("patch.written");
        if target != resolved && exists {
            std::fs::remove_file(&resolved).map_err(|e| CapabilityError::Io {
                path: request.path.clone(),
                source: e,
            })?;
        }

        let diff = diff::unified(&destination, &before, &after);
        Ok(PatchOutcome {
            path: destination,
            new_hash: Some(after_hash),
            changed_ranges: diff.changed_ranges.clone(),
            diff_artifact_id: self.store_diff(&diff)?,
            workspace_revision: self.workspace_revision(),
        })
    }
}

impl LocalFilesystem {
    /// This workspace's revision now, or `None` when it cannot be scanned.
    fn workspace_revision(&self) -> Option<String> {
        match crate::isolation::manifest::scan(self.root.path()) {
            Ok(manifest) => Some(crate::isolation::manifest::revision(&manifest).to_string()),
            Err(error) => {
                tracing::warn!(%error, "a workspace's revision could not be read");
                None
            }
        }
    }

    /// The workspace-relative path of `resolved`, a file a patch writes as
    /// [`WorkspaceRoot::resolve`] resolved it through the folder's links:
    /// the target its dispatch mark names. `None`, which counts the patch as a
    /// writer of every file of every folder, since another hard link may be in
    /// any, when no one path names what it writes: a file written `in_place`
    /// that has another hard link, whose content every name of it shows, and
    /// one whose links cannot be read. A patch never writes the root itself,
    /// which it cannot read or create as a file.
    fn reached(&self, resolved: &Path, in_place: bool) -> Option<String> {
        use std::os::unix::fs::MetadataExt as _;
        if in_place && !std::fs::metadata(resolved).is_ok_and(|held| held.nlink() <= 1) {
            return None;
        }
        self.root.relativize(resolved)
    }

    /// Whether a write at `relative`, as named or resolved through any link
    /// in the root, changes or completes a directory git takes as a
    /// repository without any `.git`: git metadata whatever it is named,
    /// refused as one under a `.git` is.
    fn writes_repository(&self, relative: &str) -> CapabilityResult<bool> {
        if crate::protected::repository_written(self.root.path(), [relative]).is_some() {
            return Ok(true);
        }
        let resolved = self.root.resolve(relative)?;
        Ok(self.root.relativize(&resolved).is_some_and(|inside| {
            !inside.is_empty()
                && crate::protected::repository_written(self.root.path(), [inside.as_str()])
                    .is_some()
        }))
    }

    /// Whether `relative`, resolved through any link in the root, lands in a
    /// protected path ([`WorkspaceRoot::is_protected`]).
    fn resolves_protected(&self, relative: &str) -> CapabilityResult<bool> {
        let resolved = self.root.resolve(relative)?;
        Ok(self
            .root
            .relativize(&resolved)
            .is_some_and(|inside| WorkspaceRoot::is_protected(&inside)))
    }

    fn store_diff(&self, diff: &diff::Diff) -> CapabilityResult<Option<ArtifactId>> {
        if diff.text.is_empty() {
            return Ok(None);
        }
        let artifact = self.artifacts.put(
            diff.text.as_bytes(),
            oath_store::artifact::PutRequest::new(ArtifactKind::Diff, "text/x-diff"),
        )?;
        Ok(Some(artifact.id))
    }
}

fn read_capability() -> Capability {
    "filesystem.read"
        .parse()
        .expect("filesystem.read is a valid capability")
}

/// The capabilities an operation list needs, in a stable order.
///
/// The design separates create, write, delete, and rename, so a grant to modify
/// an existing file does not silently authorize deleting it. Every capability a
/// patch of `operations` needs: what its authorization asks for, and what an
/// executable skill's invocation must hold before its patch is sent on.
#[must_use]
pub fn required_capabilities(operations: &[PatchOperation]) -> Vec<Capability> {
    let mut names: Vec<&'static str> = Vec::new();
    for operation in operations {
        let name = match operation {
            PatchOperation::CreateFile { .. } => "filesystem.create",
            PatchOperation::ReplaceRange { .. } | PatchOperation::Insert { .. } => {
                "filesystem.write"
            }
            PatchOperation::Delete { .. } => "filesystem.write",
            PatchOperation::DeleteFile => "filesystem.delete",
            PatchOperation::Rename { .. } => "filesystem.rename",
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
        .into_iter()
        .map(|name| name.parse().expect("built-in capability names are valid"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_lines_and_deleting_a_file_are_different_authority() {
        // 30 lists them separately, and conflating them would mean a grant to
        // edit a file also authorized removing it.
        let write = required_capabilities(&[PatchOperation::Delete {
            first_line: 1,
            last_line: 2,
        }]);
        assert_eq!(write.len(), 1);
        assert_eq!(write[0].to_string(), "filesystem.write");

        let remove = required_capabilities(&[PatchOperation::DeleteFile]);
        assert_eq!(remove[0].to_string(), "filesystem.delete");
    }

    #[test]
    fn every_operation_kind_names_a_capability() {
        let all = [
            PatchOperation::CreateFile {
                content: String::new(),
            },
            PatchOperation::ReplaceRange {
                first_line: 1,
                last_line: 1,
                content: String::new(),
            },
            PatchOperation::Insert {
                before_line: 1,
                content: String::new(),
            },
            PatchOperation::Delete {
                first_line: 1,
                last_line: 1,
            },
            PatchOperation::DeleteFile,
            PatchOperation::Rename { to: "x".into() },
        ];
        let required = required_capabilities(&all);
        let names: Vec<String> = required.iter().map(ToString::to_string).collect();
        assert_eq!(
            names,
            vec![
                "filesystem.create",
                "filesystem.write",
                "filesystem.delete",
                "filesystem.rename"
            ],
            "deduplicated and in a stable order"
        );
    }

    #[test]
    fn line_bounds_are_one_based_and_refuse_to_run_past_the_end() {
        let conflict = |detail: String| CapabilityError::PatchConflict {
            path: "f".into(),
            detail,
        };
        assert_eq!(bounds(1, 3, 5, &conflict).unwrap(), (0, 2));
        assert!(bounds(0, 1, 5, &conflict).is_err(), "zero is not a line");
        assert!(bounds(3, 2, 5, &conflict).is_err(), "backwards range");
        assert!(bounds(1, 6, 5, &conflict).is_err(), "past the end");
    }

    #[test]
    fn joining_always_terminates_the_last_line() {
        assert_eq!(
            join_lines(&["a".to_owned(), "b".to_owned()], "\n"),
            "a\nb\n"
        );
        assert_eq!(join_lines(&[], "\n"), "");
    }

    #[test]
    fn a_files_own_line_ending_survives_a_patch() {
        // Editing one line must not rewrite every other line's ending. On a
        // CRLF checkout the normalised version is a whole-file diff.
        assert_eq!(line_ending("alpha\r\nbeta\r\n"), "\r\n");
        assert_eq!(line_ending("alpha\nbeta\n"), "\n");
        assert_eq!(line_ending(""), "\n", "a new file gets the ordinary ending");
        assert_eq!(
            join_lines(&["alpha".to_owned(), "BETA".to_owned()], "\r\n"),
            "alpha\r\nBETA\r\n"
        );
    }
}

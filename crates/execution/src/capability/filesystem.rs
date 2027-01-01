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

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use oath_core::artifact::ArtifactKind;
use oath_core::capability::{AskedChange, Capability, FileWas, ResourceScope};
use oath_core::event::DispatchedFile;
use oath_core::ids::ArtifactId;
use oath_store::artifact::ArtifactStore;
use serde::{Deserialize, Serialize};

use super::diff::{self, LineRange};
use super::dispatch::{DispatchMark, Unjournaled};
use super::{Authorization, CapabilityContext, content_hash, glob};
use crate::broker::CapabilityBroker;
use crate::error::{CapabilityError, CapabilityResult};
use crate::isolation::handles::{DIRECTORY, Resolved, Tree, identity};
use crate::isolation::walk::{self, Bounds, Budget};
use crate::to_read::ToRead;
use crate::workspace::WorkspaceRoot;

/// The largest file this build will read into memory.
///
/// **Provisional.** Only that "the host should avoid returning unnecessarily
/// large content". 8 MiB is far above any source file and far below anything
/// that would exhaust a session worker, and it exists so that a path pointing
/// at a disk image is a typed error rather than an allocation.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// The largest file whose bytes [`FilesystemCapability::read_bytes_authorized`]
/// returns, to be looked at rather than read as text.
///
/// **Provisional**: what the largest request a provider takes may hold.
pub const MAX_LOOKED_AT_BYTES: u64 = oath_core::look::MAX_FILE_BYTES;

/// The most files a folder read whole may hold. **Provisional**.
pub const MAX_FOLDER_FILES: usize = 2_000;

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

/// A file's bytes, to be looked at.
///
/// `Debug` is written by hand: it says how many bytes, never what they are.
#[derive(Clone, PartialEq, Eq)]
pub struct FileBytes {
    /// The workspace-relative path.
    pub path: String,
    /// The whole file's content hash.
    pub content_hash: String,
    /// The whole of it.
    pub bytes: Vec<u8>,
}

/// A file opened to be looked at.
#[derive(Debug, Clone)]
pub struct FileToLook {
    /// Its workspace-relative path, as named.
    pub path: String,
    /// What it holds.
    pub content: ToRead,
    /// Its content hash, as a read reports it.
    pub content_hash: String,
}

impl std::fmt::Debug for FileBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileBytes")
            .field("path", &self.path)
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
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
    /// How many secret paths the search left out, results and content,
    /// for want of `workspace.secret_path_read` held standing over each.
    /// Omitted when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub secret_paths_left_out: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(count: &u64) -> bool {
    *count == 0
}

/// One mutation within a patch.
///
/// The operation list. Line numbers are one-based and inclusive, matching what
/// `inspect.file` returned, so a caller never has to convert: every operation's
/// names a line of the file as read, whatever the operations before it change
/// (`edited`, below).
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
    /// The mutations, each numbering the file as read, the one
    /// `expected_hash` names, and none changing a line another does
    /// (`edited`, below).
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
    /// Why the workspace's revision was not computed, when it was not: a
    /// scan past its bounds is partial and computes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_not_computed: Option<String>,
}

/// Reading and writing workspace files, behind the broker.
#[async_trait]
/// Each call has two forms. The two-step form authorizes first and returns an
/// [`Authorization`], and the effect then requires it, so the runtime can
/// journal `operation.authorized` in between. The one-step form does both, and
/// is what every other caller uses. Either way authority is decided here, once.
pub trait FilesystemCapability: Send + Sync + std::fmt::Debug {
    /// The secret-path rules the file tools judge a path by now: what a
    /// refusal names to the model as read only once a person allows it.
    fn secret_rules(&self) -> Arc<crate::secret_paths::SecretRules>;

    /// Authorize reading or searching.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses.
    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize reading the file `path`: `filesystem.read`, and first, when
    /// it is a secret path as named or as resolved now, or another name of a
    /// secret file, `workspace.secret_path_read` over it.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses, and
    /// [`CapabilityError::ApprovalRequired`] while a secret path's read
    /// waits for a person's answer.
    fn authorize_read_file(
        &self,
        context: &CapabilityContext,
        path: &str,
    ) -> CapabilityResult<Authorization>;

    /// Authorize reading `paths` whole to send them beyond the host, as
    /// [`FilesystemCapability::authorize_read_file`] authorizes each: a
    /// remote delegation's files never carry a secret path unasked.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::authorize_read_file`].
    fn authorize_send(
        &self,
        context: &CapabilityContext,
        paths: &[String],
    ) -> CapabilityResult<Authorization>;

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

    /// What `request` would change of its file, worked out over the folder as it is by the patch's own steps and
    /// nothing of it done: what its person is shown as they are asked about it, its difference kept as an
    /// artifact, and no content of a file that holds what looks like a secret. Host side: it is for the
    /// person, and what the caller's authority does not cover is not told to the caller. `None` from one
    /// that cannot say.
    fn change_asked(&self, request: &PatchRequest) -> Option<AskedChange> {
        let _ = request;
        None
    }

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

    /// The whole of the file at `path`, at most [`MAX_LOOKED_AT_BYTES`], whatever it
    /// holds, under an authorization to read it. The default has none, so a host
    /// that has not built it refuses.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::read_authorized`].
    async fn read_bytes_authorized(
        &self,
        authorization: &Authorization,
        path: &str,
    ) -> CapabilityResult<FileBytes> {
        let _ = authorization;
        Err(CapabilityError::UnsupportedOperation {
            detail: format!("this host shows no file: {path}"),
        })
    }

    /// The file at `path`, to be looked at, under an authorization to read it: its bytes, or,
    /// of a recording or a video, a handle on it, since it may be larger than is ever held.
    /// The default reads its bytes.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::read_authorized`].
    async fn open_to_look_authorized(
        &self,
        authorization: &Authorization,
        path: &str,
    ) -> CapabilityResult<FileToLook> {
        let file = self.read_bytes_authorized(authorization, path).await?;
        Ok(FileToLook {
            path: file.path,
            content_hash: file.content_hash,
            content: file.bytes.into(),
        })
    }

    /// Every plain file below the folder at `path`, each by its path there, under an authorization
    /// to read: what a program that takes a folder whole is given. A secret path, and what is no
    /// plain file, is left out. The default has none.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::read_authorized`], and
    /// [`CapabilityError::UnsupportedOperation`] for a folder that holds more than
    /// [`MAX_FOLDER_FILES`] or [`MAX_LOOKED_AT_BYTES`].
    async fn read_folder_authorized(
        &self,
        authorization: &Authorization,
        path: &str,
    ) -> CapabilityResult<Vec<FileBytes>> {
        let _ = authorization;
        Err(CapabilityError::UnsupportedOperation {
            detail: format!("this host gives no folder: {path}"),
        })
    }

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
    /// and the file its write reaches through the root's links, its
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
        let authorization = self.authorize_read_file(context, &request.path)?;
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
#[derive(Debug, Clone)]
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
    /// The bounds of its walks: a patch's revision scan and a search.
    bounds: Bounds,
}

/// What a file tool says of a path changed between its resolution and its
/// use: a changed precondition, nothing read or written.
pub const CHANGED_SINCE_RESOLVED: &str = "changed while the call ran: a directory on the way, or the file itself, \
     is no longer what the host resolved, so nothing was read or written; read it again";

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
            bounds: Bounds::HOST,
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

    /// The same capability, its walks bounded by `bounds` rather than
    /// [`Bounds::HOST`]: for a test that shows a walk past its bounds
    /// without making one of the host's size.
    #[must_use]
    pub const fn with_walk_bounds(mut self, bounds: Bounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// The classified paths among `named`, each a path a patch writes as
    /// named, with what it resolved to through a link inside the root when
    /// it resolved: its own path and every rename's destination. Each needs
    /// `workspace.protected_path_write` naming it.
    fn classified_among(&self, named: &[(String, Option<String>)]) -> Vec<String> {
        self.classified.look_again();
        let mut targets: Vec<String> = Vec::new();
        for (path, resolved) in named {
            for candidate in std::iter::once(path).chain(resolved) {
                let candidate = candidate.trim_start_matches("./").to_owned();
                if self.classified.classifies(&candidate) && !targets.contains(&candidate) {
                    targets.push(candidate);
                }
            }
        }
        targets
    }

    /// Refuse a patch that writes a file the person's configuration is a link to, among `named`:
    /// asked before anything of a person, since no answer of theirs would let it through.
    fn refuse_configuration(&self, named: &[String]) -> CapabilityResult<()> {
        match named.iter().find(|p| self.classified.is_configuration(p)) {
            Some(path) => Err(CapabilityError::PersonConfiguration { path: path.clone() }),
            None => Ok(()),
        }
    }

    /// The classified paths `request` writes, each as named and as it
    /// resolves through the root's links now.
    fn classified_targets(&self, request: &PatchRequest) -> Vec<String> {
        let tree = Tree::open(self.root.path()).ok();
        let resolve = |path: &str| {
            tree.as_ref()
                .and_then(|tree| tree.resolve(path).ok())
                .map(|resolved| resolved.relative())
        };
        let mut named = vec![(request.path.clone(), resolve(&request.path))];
        for operation in &request.operations {
            if let PatchOperation::Rename { to } = operation {
                named.push((to.clone(), resolve(to)));
            }
        }
        self.classified_among(&named)
    }

    /// The secret paths a read of `named`, resolved as `resolved`, reaches,
    /// each the path a grant must name or lie within: it as named and as
    /// resolved, when either is or lies within a secret path; and, when neither
    /// is, a regular file with more than one name another of which is, by its
    /// own path, judged so too when the folder is too large to look through for
    /// one, since that cannot be ruled out. A repository's configuration that
    /// holds a credential is one by its resolved path, judged from what it
    /// holds.
    fn secrets_reached(&self, tree: &Tree, named: &str, resolved: &Resolved<'_>) -> Vec<String> {
        let rules = self.classified.secrets().rules();
        let mut reached: Vec<String> = Vec::new();
        for candidate in [
            named.trim_start_matches("./").to_owned(),
            resolved.relative(),
        ] {
            if rules.is_secret(&candidate) && !reached.contains(&candidate) {
                reached.push(candidate);
            }
        }
        let relative = resolved.relative();
        if !reached.contains(&relative) && configuration_holds_credential(resolved) {
            reached.push(relative);
        }
        if reached.is_empty()
            && let Some(identity) = resolved.linked_file()
            && linked_secrets(tree, &rules, self.bounds).is_none_or(|ids| ids.contains(&identity))
        {
            reached.push(resolved.relative());
        }
        reached
    }

    /// Authorize `filesystem.read` for `context`, and first, as the
    /// doubtful ones, `workspace.secret_path_read` over each secret path
    /// reading `paths` reaches as they resolve now. A path that does not
    /// resolve is judged by its name.
    fn authorize_reading(
        &self,
        context: &CapabilityContext,
        paths: &[String],
    ) -> CapabilityResult<Authorization> {
        let context = self.scoped(context);
        let asked = self.authorize_secret_reads(&context, paths)?;
        let read = context.authorize_all(self.broker.as_ref(), &[read_capability()])?;
        match asked {
            Some(asked) => read.joined(asked),
            None => Ok(read),
        }
    }

    /// `workspace.secret_path_read` over each secret path reading `paths`
    /// reaches as they resolve now, for `context`, already this
    /// capability's; `None` when they reach none. A path that does not resolve
    /// is judged by its name.
    fn authorize_secret_reads(
        &self,
        context: &CapabilityContext,
        paths: &[String],
    ) -> CapabilityResult<Option<Authorization>> {
        let tree = self.tree()?;
        let rules = self.classified.secrets().rules();
        let mut secrets: Vec<String> = Vec::new();
        for path in paths {
            let reached = match tree.resolve(path) {
                Ok(resolved) => self.secrets_reached(&tree, path, &resolved),
                Err(_) => rules
                    .is_secret(path)
                    .then(|| path.trim_start_matches("./").to_owned())
                    .into_iter()
                    .collect(),
            };
            for secret in reached {
                if !secrets.contains(&secret) {
                    secrets.push(secret);
                }
            }
        }
        let mut asked: Option<Authorization> = None;
        for secret in secrets {
            let Some(scope) = ResourceScope::workspace_path(context.workspace_id, &secret) else {
                return Err(CapabilityError::PathOutsideWorkspace { path: secret });
            };
            let authorized = context
                .authorize_scoped(
                    self.broker.as_ref(),
                    &crate::secret_paths::secret_path_read(),
                    scope,
                )?
                .reading_secret(secret);
            asked = Some(match asked {
                Some(earlier) => earlier.joined(authorized)?,
                None => authorized,
            });
        }
        Ok(asked)
    }

    /// Refuse unless `authorization` covers reading every secret path a
    /// read of `named`, as `resolved` now, reaches: judged again from the
    /// resolution the effect acts on, so a path swapped for a secret one
    /// since it was authorized is not read.
    fn require_secrets(
        &self,
        authorization: &Authorization,
        tree: &Tree,
        named: &str,
        resolved: &Resolved<'_>,
    ) -> CapabilityResult<()> {
        for secret in self.secrets_reached(tree, named, resolved) {
            authorization.require_secret(&secret)?;
        }
        Ok(())
    }

    /// Refuse unless `authorization` covers reading `resolved` when it is a
    /// repository's configuration whose `text`, as the effect read it, holds
    /// a credential: judged from the bytes returned, so one given a
    /// credential since it was authorized is not handed back without its
    /// read.
    fn require_credential_read(
        authorization: &Authorization,
        resolved: &Resolved<'_>,
        text: &str,
    ) -> CapabilityResult<()> {
        if resolved.repository_configuration()
            && crate::secret_paths::judge_git_config(text.as_bytes())
                != crate::secret_paths::GitConfig::Clean
        {
            authorization.require_secret(&resolved.relative())?;
        }
        Ok(())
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

    /// The root's directory, opened once for one call: every path the call
    /// names is resolved from it, through handles.
    fn tree(&self) -> CapabilityResult<Tree> {
        Tree::open(self.root.path()).map_err(|source| CapabilityError::Io {
            path: ".".to_owned(),
            source,
        })
    }

    /// `path`, resolved through handles from `tree`.
    fn resolve<'t>(&self, tree: &'t Tree, path: &str) -> CapabilityResult<Resolved<'t>> {
        tree.resolve(path)
            .map_err(|error| crate::workspace::unresolved(path, error))
    }

    /// The regular file `resolved` names, opened, `path` as the call
    /// named it: the failpoint `file.resolved` reached, every directory on
    /// the way and the file looked at again, and the file opened from its
    /// held directory without following a link and without blocking, its
    /// handle's own type judged, so a FIFO, a socket or a device an agent
    /// put in place of a file is refused rather than read, and a link swapped
    /// in since the resolution is never followed.
    fn opened(
        resolved: &Resolved<'_>,
        path: &str,
    ) -> CapabilityResult<(std::fs::File, rustix::fs::Stat)> {
        if resolved.is_directory() {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("{path} is a directory"),
            });
        }
        if !resolved.exists() {
            return Err(CapabilityError::PathNotFound {
                path: path.to_owned(),
            });
        }
        // Resolved, and not yet read.
        oath_core::failpoint!("file.resolved", at = resolved.subject("read"));
        let changed = |error| crate::workspace::unresolved(path, error);
        resolved.verify().map_err(changed)?;
        resolved.open_read().map_err(changed)?.ok_or_else(|| {
            CapabilityError::UnsupportedOperation {
                detail: format!("{path} is not a regular file"),
            }
        })
    }

    /// Read the regular file `resolved` names as text ([`Self::opened`]). With the
    /// text, the file's identity and its link count, which a write in place is held to
    /// and its dispatch mark judged by.
    fn read_resolved(
        &self,
        resolved: &Resolved<'_>,
        path: &str,
    ) -> CapabilityResult<(String, (u64, u64), u64)> {
        let (file, stat) = Self::opened(resolved, path)?;
        let text = text_of(file, &stat, path)?;
        Ok((text, identity(&stat), links(&stat)))
    }

    /// The whole of the regular file `resolved` names, at most
    /// [`MAX_LOOKED_AT_BYTES`], whatever it holds.
    fn bytes_resolved(&self, resolved: &Resolved<'_>, path: &str) -> CapabilityResult<Vec<u8>> {
        let (file, stat) = Self::opened(resolved, path)?;
        bytes_of(file, &stat, path, MAX_LOOKED_AT_BYTES)
    }
}

/// Whether `resolved` names a repository's configuration that holds a
/// credential, a secret path judged from its content: read through the
/// resolution's own handle, without following a link and without blocking,
/// bounded, and judged as the launch walk judges one. One that is no longer the
/// file resolved, or cannot be read, is judged to hold one, failing closed.
fn configuration_holds_credential(resolved: &Resolved<'_>) -> bool {
    if !resolved.repository_configuration() {
        return false;
    }
    match resolved.open_read() {
        Ok(Some((file, _))) => crate::secret_paths::configuration_holds_credential(file),
        // No regular file now: nothing a read of it returns.
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Every secret file in `tree` that has more than one name, by identity, as
/// `rules` judge a secret path, walked within `bounds`: what a file with more
/// than one name is judged against. `None` when the walk could not look
/// everywhere, every such file then judged one.
fn linked_secrets(
    tree: &Tree,
    rules: &Arc<crate::secret_paths::SecretRules>,
    bounds: Bounds,
) -> Option<std::collections::HashSet<(u64, u64)>> {
    struct Finding {
        rules: crate::secret_paths::SecretJudge,
        found: std::collections::HashSet<(u64, u64)>,
    }
    impl walk::Visitor for Finding {
        fn admit(&mut self, name: &OsStr, _shown: &Path) -> walk::Admit {
            if crate::isolation::manifest::skipped(name) {
                walk::Admit::Skip
            } else {
                walk::Admit::Judge
            }
        }

        fn file(
            &mut self,
            dir: &OwnedFd,
            name: &OsStr,
            shown: &Path,
            _budget: &mut Budget,
        ) -> std::io::Result<()> {
            if !self
                .rules
                .is_secret(&crate::isolation::manifest::written(shown))
            {
                return Ok(());
            }
            if let Ok(stat) = rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                && stat.st_nlink > 1
            {
                self.found.insert(identity(&stat));
            }
            Ok(())
        }

        fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
            Ok(())
        }
    }
    let start = rustix::fs::openat(tree.root(), c".", DIRECTORY, rustix::fs::Mode::empty()).ok()?;
    let mut finding = Finding {
        rules: crate::secret_paths::SecretJudge::new(Arc::clone(rules)),
        found: std::collections::HashSet::new(),
    };
    let mut budget = Budget::new(bounds);
    walk::walk(
        "secrets",
        tree,
        start,
        PathBuf::new(),
        PathBuf::new(),
        false,
        &mut budget,
        &mut finding,
    )
    .ok()?;
    budget.stopped().is_none().then_some(finding.found)
}

/// The text of the regular file `file`, `stat` its status on its handle,
/// read bounded whatever that status claimed, and refused when it is larger
/// than [`MAX_FILE_BYTES`] or is not UTF-8.
fn text_of(file: std::fs::File, stat: &rustix::fs::Stat, path: &str) -> CapabilityResult<String> {
    let bytes = bytes_of(file, stat, path, MAX_FILE_BYTES)?;
    String::from_utf8(bytes).map_err(|not_text| CapabilityError::UnsupportedOperation {
        detail: match oath_core::look::sniffed(not_text.as_bytes(), path) {
            Some((what, media_type)) => format!(
                "{path} is {what}, {media_type}, not text: look at it with artifact.view, \
                 given this path"
            ),
            None => format!("{path} is not UTF-8 text"),
        },
    })
}

/// The bytes of the regular file `file`, `stat` its status on its handle, read
/// bounded whatever that status claimed, and refused when it is larger than `most`.
fn bytes_of(
    file: std::fs::File,
    stat: &rustix::fs::Stat,
    path: &str,
    most: u64,
) -> CapabilityResult<Vec<u8>> {
    use std::io::Read as _;
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if size > most {
        return Err(CapabilityError::UnsupportedOperation {
            detail: format!("{path} is {size} bytes, above the {most}-byte read limit"),
        });
    }
    let mut bytes = Vec::new();
    file.take(most + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CapabilityError::Io {
            path: path.to_owned(),
            source: e,
        })?;
    if bytes.len() as u64 > most {
        return Err(CapabilityError::UnsupportedOperation {
            detail: format!("{path} grew past the {most}-byte read limit"),
        });
    }
    Ok(bytes)
}

/// Split `text` into lines, discarding the terminators.
fn split_lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

/// What ends `line`, one of a text split after each line feed: nothing for a last line that
/// nothing ends.
fn ending(line: &str) -> &'static str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

/// What ends the lines of `text`: what ends its first, or a line feed where nothing says.
fn usual_ending(text: &str) -> &'static str {
    match text.split_inclusive('\n').next().map_or("", ending) {
        "" => "\n",
        found => found,
    }
}

/// What `operations` leave of `before`, the file as read
/// (as built 2026-11-16).
///
/// A patch changes the lines it names and no other: every line it keeps is kept with what ended
/// it, a file of mixed endings keeping them and a last line that nothing ends staying so, and a
/// line it puts ends as the one it takes the place of, or as the one beside it. What it puts last
/// is ended, unless it takes the place of a last line that was not.
///
/// Every line number names a line of the file as read, the one a patch's
/// `expected_hash` names and `inspect.file` numbered, whatever the
/// operations before it change: a caller never converts one operation's
/// numbers for another's. Applying each to the file the one before it left,
/// as this did until then, put third operation two lines above the line it
/// named, after an insertion two lines long, and left the code it replaced in
/// place. Two operations whose lines overlap are refused, naming both, since no
/// reading of them is surely the caller's; an insertion before a line another
/// operation replaces or deletes goes before what replaces it, one before the
/// line after a range after it, and insertions before one line in the order
/// given. A file created is given its content whole: `CREATE_FILE` is not
/// combined with an operation on lines, which has no line of the file as read
/// to name.
fn edited(before: &str, operations: &[PatchOperation], path: &str) -> CapabilityResult<String> {
    /// One operation on lines, as the run of the file's lines it removes,
    /// `start..end`, empty for an insertion, and the lines it puts there.
    struct Edit {
        /// Its place among the patch's operations, from 1.
        nth: usize,
        start: usize,
        end: usize,
        lines: Vec<String>,
        /// Whether what it puts there was given with its last line ended.
        ended: bool,
        /// The lines it names, in the caller's numbers.
        names: String,
    }
    let conflict = |detail: String| CapabilityError::PatchConflict {
        path: path.to_owned(),
        detail,
    };
    let original: Vec<&str> = before.split_inclusive('\n').collect();
    let mut created = None;
    let mut edits = Vec::new();
    for (index, operation) in operations.iter().enumerate() {
        let nth = index + 1;
        let (start, end, content, names) = match operation {
            PatchOperation::CreateFile { content } => {
                if created.replace(content).is_some() {
                    return Err(conflict("a patch creates its file once".to_owned()));
                }
                continue;
            }
            PatchOperation::ReplaceRange {
                first_line,
                last_line,
                content,
            } => {
                let (first, last) = bounds(*first_line, *last_line, original.len(), &conflict)?;
                (
                    first,
                    last + 1,
                    Some(content),
                    named(*first_line, *last_line),
                )
            }
            PatchOperation::Delete {
                first_line,
                last_line,
            } => {
                let (first, last) = bounds(*first_line, *last_line, original.len(), &conflict)?;
                (first, last + 1, None, named(*first_line, *last_line))
            }
            PatchOperation::Insert {
                before_line,
                content,
            } => {
                if *before_line < 1 {
                    return Err(conflict("line numbers are one-based".to_owned()));
                }
                let at = usize::try_from(*before_line - 1).unwrap_or(usize::MAX);
                if at > original.len() {
                    return Err(conflict(format!(
                        "cannot insert before line {before_line}: the file has {} lines",
                        original.len()
                    )));
                }
                (at, at, Some(content), format!("before line {before_line}"))
            }
            // Handled by the caller: they change which file exists, not its
            // content.
            PatchOperation::DeleteFile | PatchOperation::Rename { .. } => continue,
        };
        edits.push(Edit {
            nth,
            start,
            end,
            lines: content
                .map(|content| split_lines(content))
                .unwrap_or_default(),
            ended: content.is_some_and(|content| content.ends_with('\n')),
            names,
        });
    }
    if let Some(content) = created {
        if !edits.is_empty() {
            return Err(conflict(
                "CREATE_FILE gives a file its whole content; change its lines in a patch after it"
                    .to_owned(),
            ));
        }
        let mut whole = content.clone();
        if !whole.is_empty() && !whole.ends_with('\n') {
            whole.push_str(usual_ending(content));
        }
        return Ok(whole);
    }
    // In the file's order: an insertion ahead of what replaces the line it
    // goes before, and otherwise in the order given.
    edits.sort_by_key(|edit| (edit.start, edit.end > edit.start, edit.nth));
    // Sorted by where each starts, any two that overlap include two side by
    // side that do.
    for pair in edits.windows(2) {
        let (first, second) = (&pair[0], &pair[1]);
        if second.start < first.end {
            return Err(conflict(format!(
                "operations {} and {} change overlapping lines ({} and {}): each line number \
                 names a line of the file as read, so each line is changed by one operation",
                first.nth.min(second.nth),
                first.nth.max(second.nth),
                if first.nth < second.nth {
                    &first.names
                } else {
                    &second.names
                },
                if first.nth < second.nth {
                    &second.names
                } else {
                    &first.names
                },
            )));
        }
    }
    let usual = usual_ending(before);
    // A line that nothing ended, the file's last, is ended once another follows it.
    let put = |after: &mut String, line: &str, ends: &str| {
        if !after.is_empty() && !after.ends_with('\n') {
            after.push_str(usual);
        }
        after.push_str(line);
        after.push_str(ends);
    };
    let mut after = String::with_capacity(before.len());
    let mut kept = 0;
    for edit in edits {
        for line in &original[kept..edit.start] {
            put(&mut after, line, "");
        }
        let replaced = &original[edit.start..edit.end];
        let beside = (replaced.last())
            .or_else(|| edit.start.checked_sub(1).and_then(|at| original.get(at)))
            .or_else(|| original.first());
        let last = edit.lines.len().saturating_sub(1);
        for (nth, line) in edit.lines.iter().enumerate() {
            let of = replaced.get(nth).or(beside).map_or("", |line| ending(line));
            let was_open = nth == last
                && !edit.ended
                && edit.end == original.len()
                && replaced.last().is_some_and(|line| ending(line).is_empty());
            let ends = match of {
                _ if was_open => "",
                "" => usual,
                of => of,
            };
            put(&mut after, line, ends);
        }
        kept = edit.end;
    }
    for line in &original[kept..] {
        put(&mut after, line, "");
    }
    Ok(after)
}

/// The lines `first_line..=last_line` name, in a caller's words.
fn named(first_line: u64, last_line: u64) -> String {
    if first_line == last_line {
        format!("line {first_line}")
    } else {
        format!("lines {first_line} to {last_line}")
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
    fn secret_rules(&self) -> Arc<crate::secret_paths::SecretRules> {
        self.classified.secrets().rules()
    }

    fn current_hash(&self, path: &str) -> Option<String> {
        let tree = self.tree().ok()?;
        let resolved = self.resolve(&tree, path).ok()?;
        let (file, _) = Self::opened(&resolved, path).ok()?;
        match ToRead::of(file, path).ok()? {
            ToRead::Bytes(bytes) => Some(content_hash(&bytes)),
            // Gigabytes, perhaps, and asked of before every call: one of another size holds
            // something else, and one nothing of which has changed is what it was.
            ToRead::Open(held) if held.is_another_size() => None,
            ToRead::Open(held) => held.digest().ok().map(super::hash_of),
        }
    }

    fn authorize_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        self.scoped(context)
            .authorize_all(self.broker.as_ref(), &[read_capability()])
    }

    fn authorize_read_file(
        &self,
        context: &CapabilityContext,
        path: &str,
    ) -> CapabilityResult<Authorization> {
        self.authorize_reading(context, &[path.to_owned()])
    }

    fn authorize_send(
        &self,
        context: &CapabilityContext,
        paths: &[String],
    ) -> CapabilityResult<Authorization> {
        self.authorize_reading(context, paths)
    }

    fn authorize_patch(
        &self,
        context: &CapabilityContext,
        request: &PatchRequest,
    ) -> CapabilityResult<Authorization> {
        check_operations(request)?;
        // A path a policy classifies needs `workspace.protected_path_write`
        // naming it, which the host's built-in rule asks the person about.
        // Asked first, as the doubtful one, so a one-use grant for the write is
        // not spent on a call the question stops.
        let targets = self.classified_targets(request);
        self.refuse_configuration(&targets)?;
        let context = self.scoped(context);
        // A patch of an existing secret path reads it, and its diff is
        // stored, so its read is asked first; creating one is not.
        let mut protected: Option<Authorization> = match self.tree()?.resolve(&request.path) {
            Ok(resolved) if resolved.exists() && !resolved.is_directory() => {
                self.authorize_secret_reads(&context, std::slice::from_ref(&request.path))?
            }
            _ => None,
        };
        for target in targets {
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

    fn change_asked(&self, request: &PatchRequest) -> Option<AskedChange> {
        let mut change = AskedChange {
            path: plain(&request.path),
            named: None,
            moved_to: None,
            creates: false,
            deletes: false,
            was: None,
            diff_artifact_id: None,
            secret: false,
            unkept: false,
            refused: None,
        };
        if let Err(why) = self.work_out(request, &mut change) {
            change.refused = Some(why.to_string());
        }
        Some(change)
    }

    fn read_to_send(
        &self,
        authorization: &Authorization,
        path: &str,
        max_bytes: u64,
    ) -> CapabilityResult<FileText> {
        authorization.require(&[read_capability()])?;
        if WorkspaceRoot::is_protected(path) {
            return Err(CapabilityError::ProtectedPath {
                path: path.to_owned(),
            });
        }
        // Resolved once, and read through what that resolution holds, so a
        // file outside the folder swapped in since is never sent away.
        let tree = self.tree()?;
        let resolved = self.resolve(&tree, path)?;
        if WorkspaceRoot::is_protected(&resolved.relative()) {
            return Err(CapabilityError::ProtectedPath {
                path: path.to_owned(),
            });
        }
        // Never a secret path unasked.
        self.require_secrets(authorization, &tree, path, &resolved)?;
        let (text, _, _) = self.read_resolved(&resolved, path)?;
        Self::require_credential_read(authorization, &resolved, &text)?;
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
        let request = request.clone();
        self.aside(move |this| this.read_now(&authorization, &request))
            .await
    }

    async fn read_bytes_authorized(
        &self,
        authorization: &Authorization,
        path: &str,
    ) -> CapabilityResult<FileBytes> {
        authorization.require(&[read_capability()])?;
        let tree = self.tree()?;
        let resolved = self.resolve(&tree, path)?;
        // As a read of its text is: a secret path only under its own read.
        self.require_secrets(authorization, &tree, path, &resolved)?;
        let bytes = self.bytes_resolved(&resolved, path)?;
        if let Ok(text) = std::str::from_utf8(&bytes) {
            Self::require_credential_read(authorization, &resolved, text)?;
        }
        Ok(FileBytes {
            path: path.to_owned(),
            content_hash: content_hash(&bytes),
            bytes,
        })
    }

    async fn open_to_look_authorized(
        &self,
        authorization: &Authorization,
        path: &str,
    ) -> CapabilityResult<FileToLook> {
        authorization.require(&[read_capability()])?;
        let unread = |why: String| CapabilityError::UnsupportedOperation {
            detail: format!("{path} {why}"),
        };
        let content = {
            let tree = self.tree()?;
            let resolved = self.resolve(&tree, path)?;
            // As a read of its text is: a secret path only under its own read.
            self.require_secrets(authorization, &tree, path, &resolved)?;
            let (file, _) = Self::opened(&resolved, path)?;
            let content = ToRead::of(file, path).map_err(|error| unread(error.to_string()))?;
            if let ToRead::Bytes(bytes) = &content
                && let Ok(text) = std::str::from_utf8(bytes)
            {
                Self::require_credential_read(authorization, &resolved, text)?;
            }
            content
        };
        let held = content.clone();
        let digest = tokio::task::spawn_blocking(move || held.digest())
            .await
            .map_err(|error| unread(error.to_string()))?
            .map_err(|source| CapabilityError::Io {
                path: path.to_owned(),
                source,
            })?;
        Ok(FileToLook {
            path: path.to_owned(),
            content_hash: super::hash_of(digest),
            content,
        })
    }

    async fn read_folder_authorized(
        &self,
        authorization: &Authorization,
        path: &str,
    ) -> CapabilityResult<Vec<FileBytes>> {
        authorization.require(&[read_capability()])?;
        let too_much = || CapabilityError::UnsupportedOperation {
            detail: format!(
                "{path} holds more than {MAX_FOLDER_FILES} files or \
                 {MAX_LOOKED_AT_BYTES} bytes"
            ),
        };
        let mut found = Vec::new();
        {
            let tree = self.tree()?;
            let resolved = self.resolve(&tree, path)?;
            let Some(dir) = resolved.directory() else {
                return Err(CapabilityError::InvalidArguments {
                    detail: format!("{path} is no folder"),
                });
            };
            let start = rustix::fs::openat(dir, c".", DIRECTORY, rustix::fs::Mode::empty())
                .map_err(|errno| CapabilityError::Io {
                    path: path.to_owned(),
                    source: errno.into(),
                })?;
            let real = PathBuf::from(resolved.relative());
            let mut budget = Budget::new(self.bounds);
            walk::walk(
                "read",
                &tree,
                start,
                PathBuf::new(),
                real,
                true,
                &mut budget,
                &mut Plain(&mut found),
            )
            .map_err(|source| CapabilityError::Io {
                path: path.to_owned(),
                source,
            })?;
            if budget.stopped().is_some() {
                return Err(too_much());
            }
        }
        if found.len() > MAX_FOLDER_FILES {
            return Err(too_much());
        }
        let (mut files, mut bytes) = (Vec::new(), 0u64);
        for (shown, real) in found {
            match self.read_bytes_authorized(authorization, &real).await {
                Ok(file) => {
                    bytes += file.bytes.len() as u64;
                    if bytes > MAX_LOOKED_AT_BYTES {
                        return Err(too_much());
                    }
                    files.push(FileBytes {
                        path: shown,
                        ..file
                    });
                }
                Err(CapabilityError::NotAuthorized { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(files)
    }

    async fn search_authorized(
        &self,
        authorization: Authorization,
        request: &SearchRequest,
    ) -> CapabilityResult<SearchResults> {
        let request = request.clone();
        self.aside(move |this| this.search_now(&authorization, &request))
            .await
    }

    async fn patch_authorized(
        &self,
        authorization: Authorization,
        request: &PatchRequest,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<PatchOutcome> {
        check_operations(request)?;
        authorization.require(&required_capabilities(&request.operations))?;

        // Every path is resolved once, through handles, and every check after
        // is judged from what that one resolution's walk held.
        let tree = self.tree()?;
        let reached = self.reached(&tree, request)?;
        let Reached { source, renamed } = &reached;
        // A path classified now, whatever it was when the call was
        // authorized, is written only under `workspace.protected_path_write`,
        // judged from the same resolution.
        let mut named = vec![(request.path.clone(), Some(source.relative()))];
        named.extend(
            renamed
                .iter()
                .map(|(to, resolved)| (to.clone(), Some(resolved.relative()))),
        );
        let classified = self.classified_among(&named);
        self.refuse_configuration(&classified)?;
        if !classified.is_empty() {
            authorization.require(&[crate::protected::protected_path_write()])?;
        }
        let exists = must_be(request, source)?;
        let (before, read, stamp) = if exists {
            // An existing secret path is patched only under its read, judged
            // from this resolution.
            self.require_secrets(&authorization, &tree, &request.path, source)?;
            let (file, stat) = Self::opened(source, &request.path)?;
            let text = text_of(file, &stat, &request.path)?;
            (
                text,
                Some((identity(&stat), links(&stat))),
                Some(stamp(&stat)),
            )
        } else {
            (String::new(), None, None)
        };
        let landing = landing(&reached, request)?;
        // What its person was asked about is what is done, or nothing is.
        if let Some(asked) = authorization.asked() {
            let (path, moved_to) = places(&reached, &landing);
            let is_as_it_was = match &asked.was {
                None => false,
                Some(FileWas::Absent) => !exists,
                Some(FileWas::Content { digest }) => {
                    exists && content_hash(before.as_bytes()) == *digest
                }
                Some(FileWas::Status { stamp: was }) => stamp.as_ref() == Some(was),
            };
            if !is_as_it_was || asked.path != path || asked.moved_to != moved_to {
                return Err(CapabilityError::PatchConflict {
                    path: request.path.clone(),
                    detail: "the file is not as it was when the person was asked about this \
                             change, so nothing of it was done: read it again, and make the \
                             change to it as it is now"
                        .to_owned(),
                });
            }
        }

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
        let after = edited(&before, &request.operations, &request.path)?;
        let Landing {
            destination,
            target,
            deletes: deleted,
        } = landing;

        let changed = |path: &str| {
            let path = path.to_owned();
            move |error| crate::workspace::unresolved(&path, error)
        };
        let before_hash = exists.then(|| content_hash(before.as_bytes()));
        if deleted {
            let (read, _) = read.expect("a file deleted was read");
            // Nothing is written before the mark, and the mark is committed
            // while the resolution's handles are held. Removing a name unlinks
            // that name alone, whatever else links its file.
            mark.dispatched(vec![DispatchedFile {
                path: request.path.clone(),
                before: before_hash,
                after: None,
                target: Some(source.relative()),
            }])?;
            // Marked, resolved, and not yet removed.
            oath_core::failpoint!("file.resolved", at = source.subject("delete"));
            source.verify().map_err(changed(&request.path))?;
            source.remove(read).map_err(changed(&request.path))?;
            let diff = diff::unified(&request.path, &before, "");
            let (workspace_revision, revision_not_computed) = self.workspace_revision();
            return Ok(PatchOutcome {
                path: request.path.clone(),
                new_hash: None,
                changed_ranges: Vec::new(),
                diff_artifact_id: self.store_diff(&diff)?,
                workspace_revision,
                revision_not_computed,
            });
        }

        let after_hash = content_hash(after.as_bytes());
        let moved = target.relative() != source.relative() && exists;
        // What the patch will leave, file by file, so the next host can tell
        // from the files alone whether it was applied: a rename names the file
        // it empties and the one it fills. Each names the file its write
        // reaches through the folder's links, its target, as the one resolution
        // reached it: a rename's destination is a file it makes, and only a
        // file that existed is written in place. A file written in place that
        // has another hard link names no one path.
        let files = if moved {
            vec![
                DispatchedFile {
                    path: request.path.clone(),
                    before: before_hash,
                    after: None,
                    target: Some(source.relative()),
                },
                DispatchedFile {
                    path: destination.clone(),
                    before: None,
                    after: Some(after_hash.clone()),
                    target: Some(target.relative()),
                },
            ]
        } else {
            let alone = read.is_none_or(|(_, links)| links <= 1);
            vec![DispatchedFile {
                path: destination.clone(),
                before: before_hash,
                after: Some(after_hash.clone()),
                target: alone.then(|| target.relative()),
            }]
        };
        mark.dispatched(files)?;
        match read {
            Some((read, _)) if moved => {
                // The new written by handle, then the old unlinked by handle.
                oath_core::failpoint!("file.resolved", at = target.subject("rename"));
                source.verify().map_err(changed(&request.path))?;
                target.verify().map_err(changed(&destination))?;
                target
                    .create(after.as_bytes())
                    .map_err(changed(&destination))?;
                // Written, and the outcome not yet recorded.
                oath_core::failpoint!("patch.written");
                source.remove(read).map_err(changed(&request.path))?;
            }
            Some((read, _)) => {
                oath_core::failpoint!("file.resolved", at = target.subject("write"));
                target.verify().map_err(changed(&destination))?;
                target
                    .write_in_place(read, after.as_bytes())
                    .map_err(changed(&destination))?;
                oath_core::failpoint!("patch.written");
            }
            None => {
                oath_core::failpoint!("file.resolved", at = target.subject("create"));
                target.verify().map_err(changed(&destination))?;
                target
                    .create(after.as_bytes())
                    .map_err(changed(&destination))?;
                oath_core::failpoint!("patch.written");
            }
        }

        let diff = diff::unified(&destination, &before, &after);
        let (workspace_revision, revision_not_computed) = self.workspace_revision();
        Ok(PatchOutcome {
            path: destination,
            new_hash: Some(after_hash),
            changed_ranges: diff.changed_ranges.clone(),
            diff_artifact_id: self.store_diff(&diff)?,
            workspace_revision,
            revision_not_computed,
        })
    }
}

/// The file a patch names and each place it would move it to, as one resolution reached them.
struct Reached<'t> {
    source: Resolved<'t>,
    renamed: Vec<(String, Resolved<'t>)>,
}

/// Where a patch leaves its file.
struct Landing<'r, 't> {
    /// Where its result is, as the patch names that.
    destination: String,
    /// The same, as it was reached.
    target: &'r Resolved<'t>,
    /// Whether the file is taken away.
    deletes: bool,
}

/// The longest path a patch may name, in bytes as a record writes it: the longest the system has
/// a name for.
const MOST_PATH: usize = 4096;

/// Refuse a patch that says nothing, or two things at once, or names what can be no file.
fn check_operations(request: &PatchRequest) -> CapabilityResult<()> {
    let refused = |detail: &str| {
        Err(CapabilityError::InvalidArguments {
            detail: detail.to_owned(),
        })
    };
    if request.operations.is_empty() {
        return refused("a patch with no operations changes nothing");
    }
    // No file has a longer name, and every record of the call and of a question about it repeats
    // it: measured as those write it.
    let named = (request.operations.iter())
        .filter_map(|op| match op {
            PatchOperation::Rename { to } => Some(to),
            _ => None,
        })
        .chain([&request.path]);
    for path in named {
        if serde_json::to_string(path).map_or(usize::MAX, |written| written.len()) > MOST_PATH + 2 {
            return refused("a path is longer than any file's");
        }
    }
    let deletes = (request.operations.iter()).any(|op| matches!(op, PatchOperation::DeleteFile));
    if deletes && request.operations.len() > 1 {
        return refused(
            "DELETE_FILE stands alone: whatever else the patch does would be to a file that is gone",
        );
    }
    Ok(())
}

/// Whether the file `request` names, reached as `source`, is there, refused where a patch of it needs the
/// other.
fn must_be(request: &PatchRequest, source: &Resolved<'_>) -> CapabilityResult<bool> {
    let creates =
        (request.operations.iter()).any(|op| matches!(op, PatchOperation::CreateFile { .. }));
    match (source.exists(), creates) {
        (true, true) => Err(CapabilityError::PatchConflict {
            path: request.path.clone(),
            detail: "the file already exists".to_owned(),
        }),
        (false, false) => Err(CapabilityError::PathNotFound {
            path: request.path.clone(),
        }),
        (exists, _) => Ok(exists),
    }
}

/// Where `request` leaves the file it was `reached` by.
fn landing<'r, 't>(
    reached: &'r Reached<'t>,
    request: &PatchRequest,
) -> CapabilityResult<Landing<'r, 't>> {
    // A rename that lands on an existing file would destroy it, which is a
    // write and a delete wearing a rename's authority. The design separates the
    // three, and `CreateFile` refuses to clobber for the same reason: this is
    // that guard on the other path.
    if let Some((to, _)) = reached.renamed.iter().find(|(_, to)| to.exists()) {
        return Err(CapabilityError::PatchConflict {
            path: to.clone(),
            detail: "the destination already exists; renaming onto it would destroy content that \
                     rename authority does not cover"
                .to_owned(),
        });
    }
    let (destination, target) = match reached.renamed.last() {
        Some((to, resolved)) => (to.clone(), resolved),
        None => (request.path.clone(), &reached.source),
    };
    Ok(Landing {
        destination,
        target,
        deletes: matches!(request.operations[..], [PatchOperation::DeleteFile]),
    })
}

/// The file a patch changes, where it is, and where it moves it to: for one that is not there yet, where it
/// is made.
fn places(reached: &Reached<'_>, landing: &Landing<'_, '_>) -> (String, Option<String>) {
    let (source, target) = (reached.source.relative(), landing.target.relative());
    if !reached.source.exists() {
        return (target, None);
    }
    let moved_to = (target != source).then_some(target);
    (source, moved_to)
}

/// How many names a file has.
fn links(stat: &rustix::fs::Stat) -> u64 {
    #[allow(clippy::useless_conversion)]
    u64::from(stat.st_nlink)
}

/// What a file's status says it is, in one word: its identity, its size and when it changed.
fn stamp(stat: &rustix::fs::Stat) -> String {
    format!(
        "{}:{}:{}:{}.{}:{}.{}",
        stat.st_dev,
        stat.st_ino,
        stat.st_size,
        stat.st_mtime,
        stat.st_mtime_nsec,
        stat.st_ctime,
        stat.st_ctime_nsec
    )
}

/// `path` without what names nothing in it: `./src//lib.rs` is `src/lib.rs`.
fn plain(path: &str) -> String {
    path.split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect::<Vec<_>>()
        .join("/")
}

impl LocalFilesystem {
    /// Reach every path of `request` in `tree`, refusing one that is protected.
    ///
    /// Write access to source files does not imply `.git` mutation, and
    /// nothing writes a project's `.oath`. Checked on the destination too: a
    /// rename is a write wherever it lands. Each is checked as named and
    /// again as resolved, so a link inside the root that leads into either
    /// is refused too.
    fn reached<'t>(&self, tree: &'t Tree, request: &PatchRequest) -> CapabilityResult<Reached<'t>> {
        let one = |path: &str| -> CapabilityResult<Resolved<'t>> {
            let protected = || CapabilityError::ProtectedPath {
                path: path.to_owned(),
            };
            if WorkspaceRoot::is_protected(path) {
                return Err(protected());
            }
            let resolved = self.resolve(tree, path)?;
            if WorkspaceRoot::is_protected(&resolved.relative())
                || resolved.repository_written().is_some()
            {
                return Err(protected());
            }
            Ok(resolved)
        };
        let mut renamed = Vec::new();
        for operation in &request.operations {
            if let PatchOperation::Rename { to } = operation {
                renamed.push((to.clone(), one(to)?));
            }
        }
        Ok(Reached {
            source: one(&request.path)?,
            renamed,
        })
    }

    /// Work out what `request` would change into `change`, as far as it can be: an error is why it would not
    /// be made.
    fn work_out(&self, request: &PatchRequest, change: &mut AskedChange) -> CapabilityResult<()> {
        check_operations(request)?;
        let tree = self.tree()?;
        let reached = self.reached(&tree, request)?;
        let source = &reached.source;
        change.path = source.relative();
        let mut before = Some(String::new());
        if source.exists() {
            change.secret = !(self.secrets_reached(&tree, &request.path, source)).is_empty();
            let (file, stat) = Self::opened(source, &request.path)?;
            if change.secret {
                change.was = Some(FileWas::Status {
                    stamp: stamp(&stat),
                });
                before = None;
            } else {
                let text = text_of(file, &stat, &request.path)?;
                change.was = Some(FileWas::Content {
                    digest: content_hash(text.as_bytes()),
                });
                before = Some(text);
            }
        } else {
            change.was = Some(FileWas::Absent);
        }
        let exists = must_be(request, source)?;
        let landing = landing(&reached, request)?;
        (change.creates, change.deletes) = (!exists, landing.deletes);
        (change.path, change.moved_to) = places(&reached, &landing);
        let named = if exists {
            &request.path
        } else {
            &landing.destination
        };
        change.named = (plain(named) != change.path).then(|| named.clone());
        let Some(before) = before else {
            return Ok(());
        };
        if let Some(expected) = &request.expected_hash
            && content_hash(before.as_bytes()) != *expected
        {
            return Err(CapabilityError::StaleRevision {
                path: request.path.clone(),
                expected_hash: expected.clone(),
                current_hash: content_hash(before.as_bytes()),
            });
        }
        let after = if landing.deletes {
            String::new()
        } else {
            edited(&before, &request.operations, &request.path)?
        };
        let at = change.moved_to.as_ref().unwrap_or(&change.path);
        // One that cannot be kept to be shown is still what the call is held to, and its person is
        // told that it is not shown.
        match self.store_diff(&diff::unified(at, &before, &after)) {
            Ok(kept) => change.diff_artifact_id = kept,
            Err(error) => {
                tracing::warn!(%error, "what a patch would change could not be kept");
                change.unkept = true;
            }
        }
        Ok(())
    }
}

/// A search being made by a walk: each file opened from its directory's handle
/// as a read opens one, a link followed by the handle resolver and kept only
/// when it lands inside the folder.
struct Searching<'a> {
    tree: &'a Tree,
    request: &'a SearchRequest,
    limit: usize,
    hits: Vec<SearchHit>,
    files: Vec<oath_core::context::SourceFile>,
    truncated: bool,
    files_searched: u64,
    /// What is a secret path.
    secrets: crate::secret_paths::SecretJudge,
    /// Whether the agent holds a secret path's read standing.
    held: &'a dyn Fn(&str) -> bool,
    /// The bounds of the walk that looks for a secret file's other names.
    bounds: Bounds,
    /// The secret files with more than one name, by identity, looked for
    /// once, at the first file found with more than one name; `Some(None)`
    /// when that walk could not look everywhere.
    linked: Option<Option<std::collections::HashSet<(u64, u64)>>>,
    /// How many secret paths were left out.
    left_out: u64,
}

impl Searching<'_> {
    /// Whether the file at `relative`, reached as `reached` too, and
    /// `stat` when it is open, is a secret path whose read the agent does
    /// not hold standing, which the search leaves out.
    fn withheld(
        &mut self,
        relative: &str,
        reached: Option<&str>,
        stat: Option<&rustix::fs::Stat>,
    ) -> bool {
        let mut secret: Vec<&str> = Vec::new();
        for path in std::iter::once(relative).chain(reached) {
            if self.secrets.is_secret(path) {
                secret.push(path);
            }
        }
        if secret.is_empty()
            && let Some(stat) = stat
            && stat.st_nlink > 1
        {
            let (tree, secrets, bounds) = (self.tree, self.secrets.rules(), self.bounds);
            let linked = self
                .linked
                .get_or_insert_with(|| linked_secrets(tree, secrets, bounds));
            if linked
                .as_ref()
                .is_none_or(|ids| ids.contains(&identity(stat)))
            {
                secret.push(relative);
            }
        }
        secret.iter().any(|path| !(self.held)(path))
    }

    /// Search the file at `shown`, reached as `reached` through a link,
    /// which `open` opens, as a read opens one: judged a regular file on its
    /// handle, bounded, and UTF-8; and left out, counted, when it is a
    /// secret path whose read is not held standing, a repository's
    /// `configuration` among them when what it holds is a credential.
    fn search(
        &mut self,
        shown: &Path,
        reached: Option<&str>,
        configuration: bool,
        open: impl FnOnce() -> Option<(std::fs::File, rustix::fs::Stat)>,
        budget: &mut Budget,
    ) {
        let relative = crate::isolation::manifest::written(shown);
        // The work bound is charged before the glob is evaluated, not
        // after. Testing the pattern first meant a pathological glob
        // could burn unbounded time while `files_searched` stayed at
        // zero, so the bound never applied to the work it names.
        if self.files_searched as usize >= MAX_SEARCHED_FILES {
            self.truncated = true;
            return;
        }
        self.files_searched += 1;
        if let Some(pattern) = &self.request.glob
            && !glob::matches(pattern, &relative)
        {
            return;
        }
        if self.withheld(&relative, reached, None) {
            self.left_out += 1;
            return;
        }
        // Judged, and not yet opened.
        oath_core::failpoint!(
            "file.resolved",
            at = self.tree.subject("search", Path::new(&relative))
        );
        let Some((file, stat)) = open() else {
            return;
        };
        // Another name of a secret file, judged once it is open.
        if stat.st_nlink > 1 && self.withheld(&relative, reached, Some(&stat)) {
            self.left_out += 1;
            return;
        }
        if !budget.bytes(
            u64::try_from(stat.st_size)
                .unwrap_or(u64::MAX)
                .min(MAX_FILE_BYTES),
        ) {
            return;
        }
        let Ok(text) = text_of(file, &stat, &relative) else {
            return;
        };
        // A repository's configuration holding a credential, judged from
        // the bytes read, by the path a grant names.
        if configuration
            && crate::secret_paths::judge_git_config(text.as_bytes())
                != crate::secret_paths::GitConfig::Clean
            && !(self.held)(reached.unwrap_or(&relative))
        {
            self.left_out += 1;
            return;
        }
        let hits_before = self.hits.len();
        for (index, line) in text.lines().enumerate() {
            if !line.contains(&self.request.query) {
                continue;
            }
            if self.hits.len() >= self.limit {
                self.truncated = true;
                break;
            }
            self.hits.push(SearchHit {
                path: relative.clone(),
                line_number: index as u64 + 1,
                text: line.to_owned(),
            });
        }
        if self.hits.len() > hits_before {
            self.files.push(oath_core::context::SourceFile {
                path: relative,
                content_hash: content_hash(text.as_bytes()),
            });
        }
    }
}

/// The plain files a walk meets, each as it is shown there and by where it is.
struct Plain<'a>(&'a mut Vec<(String, String)>);

impl walk::Visitor for Plain<'_> {
    fn file(
        &mut self,
        _dir: &OwnedFd,
        _name: &OsStr,
        _shown: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<()> {
        Ok(())
    }

    fn file_at(
        &mut self,
        _dir: &OwnedFd,
        _name: &OsStr,
        shown: &Path,
        real: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<()> {
        let written = crate::isolation::manifest::written;
        self.0.push((written(shown), written(real)));
        Ok(())
    }

    fn link(
        &mut self,
        _dir: &OwnedFd,
        _name: &OsStr,
        _shown: &Path,
        _real: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<Option<PathBuf>> {
        Ok(None)
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn done(&self) -> bool {
        self.0.len() > MAX_FOLDER_FILES
    }
}

impl walk::Visitor for Searching<'_> {
    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        self.file_at(dir, name, shown, shown, budget)
    }

    fn file_at(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        real: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        // Under a linked directory a file is judged by where it is too, not
        // only by the link's name: a secret rule that names a directory,
        // `**/.kube/config` or a policy file's `vault`, would otherwise miss
        // it.
        let reached = (real != shown).then(|| crate::isolation::manifest::written(real));
        let configuration = crate::isolation::handles::repository_configuration(
            name,
            real.parent().and_then(Path::file_name),
            dir,
        );
        self.search(
            shown,
            reached.as_deref(),
            configuration,
            || walk::open_regular(dir, name).ok().flatten(),
            budget,
        );
        Ok(())
    }

    fn link(
        &mut self,
        _dir: &OwnedFd,
        _name: &OsStr,
        shown: &Path,
        real: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<Option<PathBuf>> {
        // Containment is checked on this route too: a link is followed by
        // the resolver, and kept only when it lands inside the folder, so a
        // linked directory cannot carry the search out of the workspace and
        // report a hit under a workspace-relative path that is a fiction.
        let Ok(resolved) = self
            .tree
            .resolve(&crate::isolation::manifest::written(real))
        else {
            // Outside the root, or dangling. Either way not ours.
            return Ok(None);
        };
        if resolved.is_directory() {
            return Ok(Some(PathBuf::from(resolved.relative())));
        }
        if resolved.leaf_type() == Some(rustix::fs::FileType::RegularFile) {
            let reached = resolved.relative();
            self.search(
                shown,
                Some(&reached),
                resolved.repository_configuration(),
                || resolved.open_read().ok().flatten(),
                budget,
            );
        }
        Ok(None)
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn done(&self) -> bool {
        self.truncated
    }
}

impl LocalFilesystem {
    /// `work` on a thread kept for what waits on the disk, so a long walk holds up neither
    /// another call beside it nor whoever watches the turn. Stopped waiting for, it ends by
    /// its own bounds.
    async fn aside<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self) -> CapabilityResult<T> + Send + 'static,
    ) -> CapabilityResult<T> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || work(&this))
            .await
            .unwrap_or_else(|ended| match ended.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => Err(CapabilityError::UnsupportedOperation {
                    detail: "the host is stopping".to_owned(),
                }),
            })
    }

    /// [`FilesystemCapability::read_authorized`], on this thread.
    fn read_now(
        &self,
        authorization: &Authorization,
        request: &ReadRequest,
    ) -> CapabilityResult<FileContent> {
        authorization.require(&[read_capability()])?;
        let tree = self.tree()?;
        let resolved = self.resolve(&tree, &request.path)?;
        // A secret path is read only under its own read.
        self.require_secrets(authorization, &tree, &request.path, &resolved)?;
        let (text, _, _) = self.read_resolved(&resolved, &request.path)?;
        Self::require_credential_read(authorization, &resolved, &text)?;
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

    /// [`FilesystemCapability::search_authorized`], on this thread.
    fn search_now(
        &self,
        authorization: &Authorization,
        request: &SearchRequest,
    ) -> CapabilityResult<SearchResults> {
        authorization.require(&[read_capability()])?;
        if request.query.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "an empty query matches everything and helps nobody".to_owned(),
            });
        }
        let tree = self.tree()?;
        let io = |path: &str| {
            let path = path.to_owned();
            move |source: std::io::Error| CapabilityError::Io { path, source }
        };
        // The directory searched, resolved through handles and walked from
        // the handle its resolution reached; one that is not a directory
        // holds nothing to search.
        let (start, real) = match &request.root {
            Some(relative) => {
                let resolved = self.resolve(&tree, relative)?;
                let Some(dir) = resolved.directory() else {
                    return Ok(SearchResults {
                        hits: Vec::new(),
                        truncated: false,
                        files_searched: 0,
                        files: Vec::new(),
                        secret_paths_left_out: 0,
                    });
                };
                let dir = rustix::fs::openat(dir, c".", DIRECTORY, rustix::fs::Mode::empty())
                    .map_err(|errno| io(relative)(errno.into()))?;
                (dir, PathBuf::from(resolved.relative()))
            }
            None => (
                rustix::fs::openat(tree.root(), c".", DIRECTORY, rustix::fs::Mode::empty())
                    .map_err(|errno| io(".")(errno.into()))?,
                PathBuf::new(),
            ),
        };
        // A secret path is searched only when its read is held standing,
        // asked of the broker as a view is derived, spending, minting and
        // recording nothing.
        let context = *authorization.context();
        let broker = Arc::clone(&self.broker);
        let held = move |path: &str| {
            ResourceScope::workspace_path(context.workspace_id, path).is_some_and(|scope| {
                let mut request = context.request_for(&crate::secret_paths::secret_path_read());
                request.resource_scope = scope;
                broker.holds(&request)
            })
        };
        let mut searching = Searching {
            tree: &tree,
            request,
            limit: request.limit.unwrap_or(DEFAULT_SEARCH_LIMIT),
            hits: Vec::new(),
            files: Vec::new(),
            truncated: false,
            files_searched: 0,
            secrets: crate::secret_paths::SecretJudge::new(self.classified.secrets().rules()),
            held: &held,
            bounds: self.bounds,
            linked: None,
            left_out: 0,
        };
        let mut budget = Budget::new(self.bounds);
        walk::walk(
            "search",
            &tree,
            start,
            real.clone(),
            real,
            true,
            &mut budget,
            &mut searching,
        )
        .map_err(io("."))?;
        let Searching {
            mut hits,
            mut files,
            mut truncated,
            files_searched,
            left_out,
            ..
        } = searching;
        // A walk past its bounds is a search cut short, as one past its
        // files is.
        truncated |= budget.stopped().is_some();
        hits.sort_by(|a, b| (&a.path, a.line_number).cmp(&(&b.path, b.line_number)));
        files.sort();
        Ok(SearchResults {
            hits,
            truncated,
            files_searched,
            files,
            secret_paths_left_out: left_out,
        })
    }
}

impl LocalFilesystem {
    /// This workspace's revision now, or, when it was not computed, why: a scan
    /// past its bounds is partial and computes none, which a patch tolerates and
    /// says.
    fn workspace_revision(&self) -> (Option<String>, Option<String>) {
        match crate::isolation::manifest::scan_with(
            self.root.path(),
            self.bounds,
            &self.classified.secrets().rules(),
        ) {
            Ok(scanned) => match scanned.partial {
                None => (
                    Some(crate::isolation::manifest::revision(&scanned.manifest).to_string()),
                    None,
                ),
                Some(partial) => (None, Some(partial.to_string())),
            },
            Err(error) => {
                tracing::warn!(%error, "a workspace's revision could not be read");
                (None, Some(format!("the folder could not be read: {error}")))
            }
        }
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

    /// `line 1` to `line {count}`, as a file holds them.
    fn numbered(count: usize) -> String {
        (1..=count).map(|n| format!("line {n}\n")).collect()
    }

    fn replace(first_line: u64, last_line: u64, content: &str) -> PatchOperation {
        PatchOperation::ReplaceRange {
            first_line,
            last_line,
            content: content.to_owned(),
        }
    }

    fn insert(before_line: u64, content: &str) -> PatchOperation {
        PatchOperation::Insert {
            before_line,
            content: content.to_owned(),
        }
    }

    fn delete(first_line: u64, last_line: u64) -> PatchOperation {
        PatchOperation::Delete {
            first_line,
            last_line,
        }
    }

    // As built 2026-11-16: patch, three operations numbered against the file it
    // read, a line replaced, two inserted before a later line and a line after
    // them replaced: each lands on the line it names, the insertion moving none
    // of the later ones, in whatever order they are given. Applied each to the
    // file the one before left, the last replaced the line two above its own.
    #[test]
    fn every_operation_names_a_line_of_the_file_as_read_whatever_the_ones_before_it_change() {
        let file = numbered(50);
        let trial = [
            replace(33, 33, "thirty-three\n"),
            insert(37, "new a\nnew b\n"),
            replace(47, 47, "forty-seven a\nforty-seven b\nforty-seven c\n"),
        ];
        let after = edited(&file, &trial, "f").unwrap();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), 54);
        assert_eq!(lines[31], "line 32");
        assert_eq!(lines[32], "thirty-three");
        assert_eq!(lines[35], "line 36");
        assert_eq!(&lines[36..38], ["new a", "new b"]);
        assert_eq!(lines[38], "line 37");
        assert_eq!(lines[47], "line 46");
        assert_eq!(
            &lines[48..51],
            ["forty-seven a", "forty-seven b", "forty-seven c"]
        );
        assert_eq!(lines[51], "line 48");
        assert!(!lines.contains(&"line 47"));
        let mut reversed = trial.clone();
        reversed.reverse();
        assert_eq!(edited(&file, &reversed, "f").unwrap(), after);
    }

    // An insertion before the line a range starts at goes before what replaces
    // the range, one before the line after it goes after it, two before one
    // line go in the order given, and the file's first line and its end take
    // one each.
    #[test]
    fn an_insertion_beside_a_changed_range_goes_where_its_line_is() {
        let after = edited(
            &numbered(5),
            &[
                insert(4, "after\n"),
                replace(2, 3, "middle\n"),
                insert(2, "first\n"),
                insert(2, "second\n"),
                insert(1, "top\n"),
                insert(6, "end\n"),
            ],
            "f",
        )
        .unwrap();
        assert_eq!(
            after.lines().collect::<Vec<_>>(),
            [
                "top", "line 1", "first", "second", "middle", "after", "line 4", "line 5", "end"
            ]
        );
    }

    // Two operations whose lines overlap are refused, each named by its place
    // in the patch and the lines it names, in the order given whatever order
    // the file puts them in; an insertion within a range another changes is
    // one, and so is a line changed twice.
    #[test]
    fn operations_whose_lines_overlap_are_refused_naming_both() {
        let file = numbered(10);
        for (operations, said) in [
            (
                vec![replace(3, 5, "x\n"), delete(5, 6)],
                "operations 1 and 2 change overlapping lines (lines 3 to 5 and lines 5 to 6)",
            ),
            (
                vec![delete(5, 6), replace(3, 5, "x\n")],
                "operations 1 and 2 change overlapping lines (lines 5 to 6 and lines 3 to 5)",
            ),
            (
                vec![replace(3, 5, "x\n"), insert(4, "y\n")],
                "operations 1 and 2 change overlapping lines (lines 3 to 5 and before line 4)",
            ),
            (
                vec![replace(7, 7, "a\n"), insert(1, "b\n"), replace(7, 7, "c\n")],
                "operations 1 and 3 change overlapping lines (line 7 and line 7)",
            ),
        ] {
            let Err(CapabilityError::PatchConflict { detail, .. }) =
                edited(&file, &operations, "f")
            else {
                panic!("{said}: not refused");
            };
            assert!(detail.starts_with(said), "{detail}");
        }
        // Side by side is not overlapping.
        assert_eq!(
            edited(&file, &[replace(3, 4, "x\n"), delete(5, 6)], "f")
                .unwrap()
                .lines()
                .count(),
            7
        );
    }

    // A line is named within the file as read, so one past its end is refused
    // though an insertion before it would have made a line there; and
    // `CREATE_FILE` gives a file its content whole, once and with no operation
    // on lines beside it.
    #[test]
    fn a_line_is_named_within_the_file_as_read_and_a_created_file_is_given_whole() {
        let Err(CapabilityError::PatchConflict { detail, .. }) = edited(
            &numbered(3),
            &[insert(1, "a\nb\n"), replace(5, 5, "x\n")],
            "f",
        ) else {
            panic!("a line past the file as read was replaced");
        };
        assert_eq!(detail, "line 5 is past the end of a 3-line file");
        let create = |content: &str| PatchOperation::CreateFile {
            content: content.to_owned(),
        };
        assert_eq!(
            edited("", &[create("one\ntwo\n")], "f").unwrap(),
            "one\ntwo\n"
        );
        for operations in [
            vec![create("one\n"), insert(1, "zero\n")],
            vec![create("one\n"), create("two\n")],
        ] {
            assert!(
                matches!(
                    edited("", &operations, "f"),
                    Err(CapabilityError::PatchConflict { .. })
                ),
                "{operations:?}"
            );
        }
    }

    // A patch changes the lines it names and nothing of any other, what ends them included: a line
    // it keeps is kept to the byte in a file of any endings and of mixed ones, and one it puts ends
    // as the line it takes the place of, or the one beside it.
    #[test]
    fn a_line_no_operation_names_is_kept_to_the_byte() {
        let create = |content: &str| PatchOperation::CreateFile {
            content: content.to_owned(),
        };
        let mixed = "#!/bin/sh\necho a\r\necho b\n";
        for (before, operations, after) in [
            (
                "alpha\r\nbeta\r\n",
                vec![replace(2, 2, "BETA\n")],
                "alpha\r\nBETA\r\n",
            ),
            (
                "alpha\nbeta\n",
                vec![replace(2, 2, "BETA\r\n")],
                "alpha\nBETA\n",
            ),
            (mixed, vec![replace(1, 1, "#!/bin/sh\n")], mixed),
            (
                mixed,
                vec![replace(2, 2, "echo A\n")],
                "#!/bin/sh\necho A\r\necho b\n",
            ),
            (
                mixed,
                vec![insert(3, "x\ny")],
                "#!/bin/sh\necho a\r\nx\r\ny\r\necho b\n",
            ),
            (
                mixed,
                vec![insert(1, "x\n")],
                "x\n#!/bin/sh\necho a\r\necho b\n",
            ),
            (
                mixed,
                vec![replace(1, 2, "one\ntwo\nthree\n")],
                "one\ntwo\r\nthree\r\necho b\n",
            ),
            // A last line that nothing ends stays so until something follows it or it is ended.
            ("a\nb", vec![replace(1, 1, "A\n")], "A\nb"),
            ("a\nb", vec![replace(2, 2, "B")], "a\nB"),
            ("a\nb", vec![replace(2, 2, "B\n")], "a\nB\n"),
            ("a\nb", vec![insert(3, "c")], "a\nb\nc\n"),
            ("a\nb", vec![delete(1, 1)], "b"),
            ("a\nb", vec![delete(2, 2)], "a\n"),
            ("a\nb\n", vec![delete(1, 2)], ""),
            ("", vec![insert(1, "a\nb")], "a\nb\n"),
            // A file created is as it is given, its last line ended.
            ("", vec![create("a\r\nb")], "a\r\nb\r\n"),
            ("", vec![create("a")], "a\n"),
            ("", vec![create("")], ""),
        ] {
            assert_eq!(
                edited(before, &operations, "f").unwrap(),
                after,
                "{before:?} by {operations:?}"
            );
        }
    }

    // A path no file could have is refused before anybody is asked about it, and one as long as a
    // file's may be is not.
    #[test]
    fn a_path_longer_than_any_files_is_refused_before_its_person_is_asked() {
        let named = |path: String, operations| PatchRequest {
            path,
            operations,
            expected_hash: None,
        };
        let renamed = |to: String| vec![PatchOperation::Rename { to }];
        assert!(check_operations(&named("a".repeat(MOST_PATH), vec![delete(1, 1)])).is_ok());
        for patch in [
            named("a".repeat(MOST_PATH + 1), vec![delete(1, 1)]),
            named("./".repeat(MOST_PATH) + "a", vec![delete(1, 1)]),
            named("\u{1}".repeat(MOST_PATH / 2), vec![delete(1, 1)]),
            named("a".to_owned(), renamed("b".repeat(MOST_PATH + 1))),
        ] {
            assert!(
                matches!(
                    check_operations(&patch),
                    Err(CapabilityError::InvalidArguments { .. })
                ),
                "{} bytes",
                patch.path.len()
            );
        }
    }
}

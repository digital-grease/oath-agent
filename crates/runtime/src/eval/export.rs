//! Where bundles, run records and comparisons are kept, and how they are read.
//!
//! # The evaluation store
//!
//! A bundle is not canonical history, so it must not sit where canonical
//! history does, and it must not become an artifact, because an artifact is
//! created by an event and an exporter may not append one. Records are files in a
//! directory the caller names, **outside** `state.db` and the artifact store, and the
//! directory's `eval.db` is the evaluation store calls for: it indexes every case, run
//! and comparison by its metadata form, so history can be searched, and it holds the
//! held-out audit.
//!
//! ```text
//! <root>/eval.db
//! <root>/cases/<case id>@<version>.json
//! <root>/bundles/<trace-bundle id>.json
//! <root>/runs/<eval-run id>.json
//! <root>/comparisons/<run-comparison id>.json
//! <root>/experiments/<experiment id>.json
//! <root>/regrets/<routing-regret id>.json
//! <root>/heldout/...                  the same, per held-out case
//! ```
//!
//! Every identity is the digest of the record's metadata-only form, which any
//! reader who may discover it can already see, so an identity confirms nothing
//! a reader's level withholds. Integrity is a separate body digest over the
//! whole record, shown only to a reader who sees the record as written. A file
//! that matches neither is refused on read.
//!
//! # Reading is where access is enforced
//!
//! A stored file is never returned as it was written. [`ExportDirectory::open_bundle`]
//! looks the session's owner up in the store as it is *now*, re-applies the
//! reader's access, drops what derived from events since removed, and re-checks
//! every artifact. [`ExportDirectory::read_content`] does the same and then
//! checks the content itself. [`ExportDirectory::open_comparison`] recomputes the
//! comparison from bundles opened that way. That is "at query and content-read time,
//! not just when the bundle is created".

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use oath_core::eval::{
    CaseOrigin, EvalCaseEntry, EvalRunEntry, HeldOutAction, HeldOutAuditEntry, HeldOutOutcome,
    RunComparisonEntry, Verdict,
};
use oath_core::event::{ContentRef, DomainEvent};
use oath_core::sensitivity::RetentionClass;
use oath_core::time::Clock;
use oath_store::artifact::content_digest;
use oath_store::eval::{CoveredCase, EvalStore};
use oath_telemetry::compare::{ComparisonId, RunComparison, RunSide, compare};
use oath_telemetry::eval::{CaseDescriptor, CaseSet, EvalCase, EvalRunId, EvalRunRecord};
use oath_telemetry::experiment::{ExperimentId, ExperimentManifest};
use oath_telemetry::regret::{RegretId, RoutingRegret};
use oath_telemetry::trace::bundle::Completeness;
use oath_telemetry::trace::{
    ArtifactState, ContentHandle, ContentLocator, Evidence, Gap, TraceAccess, TraceBundle,
    TraceBundleId,
};

use super::EvalError;
use super::source::ReadOnlyStore;

/// Content as it leaves the host by an evaluation's export: text with every
/// match of the secret gate's patterns replaced, at every visibility, `FULL`
/// included, after its digest was checked against the record; bytes that
/// are not text as they are (`oath_core::secret::redact`). What is recorded
/// stays as recorded.
fn exported(bytes: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(bytes) {
        Ok(text) => oath_core::secret::redact(text).into_owned().into_bytes(),
        Err(_) => bytes.to_vec(),
    }
}

/// Why content could not be read. No variant carries content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ContentError {
    /// The bundle is not discoverable to this reader, does not exist, or does
    /// not name this content. Indistinguishable on purpose.
    #[error("no such content")]
    NotFound,
    /// The reader may discover the bundle and may not read this content.
    #[error("content withheld at this trace level")]
    Withheld,
    /// The content was deleted or has expired.
    #[error("content no longer available")]
    Unavailable,
    /// The content no longer matches what the bundle recorded.
    #[error("content does not match its recorded digest")]
    Integrity,
}

/// A comparison as a reader may see it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedComparison {
    /// Recomputed from the bundles as this reader may see them.
    pub comparison: RunComparison,
    /// Whether that is identical to what was stored: `Some(false)` when
    /// deletion or retention has since removed evidence. `None` when this
    /// reader's level differs from the writer's, because answering would
    /// tell a narrower reader whether the stored copy held anything more.
    pub matches_stored: Option<bool>,
}

/// Why an export directory exists, which decides how long it is kept.
///
/// No duration is invented here. Each purpose maps onto the existing artifact
/// retention vocabulary, and the durations for that vocabulary are
/// configuration's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExportPurpose {
    /// A lab's own working exports: temporary and internal.
    LabInternal,
    /// An export a user asked for: kept like any other user artifact.
    UserRequested,
}

impl ExportPurpose {
    /// The retention class the directory is kept under.
    #[must_use]
    pub const fn retention_class(self) -> RetentionClass {
        match self {
            Self::LabInternal => RetentionClass::Ephemeral,
            Self::UserRequested => RetentionClass::Standard,
        }
    }
}

/// What an export directory says about itself, in `export.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
struct Descriptor {
    format_version: u32,
    purpose: ExportPurpose,
    retention_class: RetentionClass,
}

/// A directory of export files.
///
/// Held-out material, the runs of held-out cases, their bundles and their
/// comparisons, and the held-out cases themselves, is kept in a partition of
/// its own, and every read of it requires evaluator authority. Without it a
/// held-out record is indistinguishable from one that does not exist.
#[derive(Debug, Clone)]
pub struct ExportDirectory {
    root: PathBuf,
    descriptor: Descriptor,
    clock: std::sync::Arc<dyn Clock>,
    index: std::sync::Arc<EvalStore>,
}

/// Where a record is kept: the search partition, or held-out material under
/// the case it belongs to, so a run-scoped authority reaches only its own
/// cases' records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// Search material.
    Search,
    /// Held-out material of one case.
    HeldOut {
        /// The case's id.
        case_id: String,
        /// The case's version.
        version: u32,
    },
}

impl Placement {
    /// Where `case`'s records belong.
    #[must_use]
    pub fn of(case: &EvalCase) -> Self {
        Self::from_parts(case.set, &case.id, case.version)
    }

    fn from_parts(set: CaseSet, case_id: &str, version: u32) -> Self {
        match set {
            CaseSet::Search => Self::Search,
            CaseSet::HeldOut => Self::HeldOut {
                case_id: case_id.to_owned(),
                version,
            },
        }
    }
}

const HELD_OUT: &str = "heldout";

pub(crate) fn digest_of<T: Serialize>(value: &T) -> Result<String, EvalError> {
    let bytes = serde_json::to_vec(value).map_err(|e| EvalError::Encoding(e.to_string()))?;
    Ok(content_digest(&bytes).to_string())
}

fn io(path: &Path, source: std::io::Error) -> EvalError {
    EvalError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// The held-out cases `access`'s run-scoped authority covers.
fn covered(access: &TraceAccess) -> BTreeSet<CoveredCase> {
    access.held_out_cases().into_iter().collect()
}

/// A case's file key: its id and version.
fn case_key(id: &str, version: u32) -> String {
    format!("{id}@{version}")
}

/// An identity, made safe for a file name.
///
/// Injective: anything but an ASCII letter, digit, `_` or `-` is written as
/// `%XX` per byte, `%` included, so two identities never share a file and no
/// identity can name a path outside its directory.
fn file_name(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for byte in id.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The identity [`file_name`] encoded, or `None` for a name it did not write.
fn decoded_name(name: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(name.len());
    let mut chars = name.bytes();
    while let Some(byte) = chars.next() {
        if byte == b'%' {
            let hex = [chars.next()?, chars.next()?];
            bytes.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            bytes.push(byte);
        }
    }
    String::from_utf8(bytes).ok()
}

/// A bundle as its own principal would see it at `METADATA`: the form every
/// identity is derived from, so no identity reveals anything withheld.
fn metadata_view(bundle: &TraceBundle) -> TraceBundle {
    let principal = bundle.access.principal_id;
    bundle
        .view(&TraceAccess::new(principal), principal)
        .unwrap_or_else(|_| bundle.identity_form())
}

impl ExportDirectory {
    /// The person's evaluation directory at `root`, if it holds a store,
    /// opened as mining opens it; `None` when it holds none, creating
    /// nothing: what a session's deletion forgets in, which must not make
    /// an evaluation store where there was none.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn existing(root: &Path) -> Result<Option<Self>, EvalError> {
        if !root.join(oath_store::eval::EVAL_DATABASE_FILE).exists() {
            return Ok(None);
        }
        Self::open(root, ExportPurpose::UserRequested).map(Some)
    }

    /// Open (creating if absent) an export directory at `root`, kept for
    /// `purpose`.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] if the layout cannot be created,
    /// [`EvalError::Store`] if its evaluation store cannot be opened, and
    /// [`EvalError::PurposeMismatch`] if the directory was created for another
    /// purpose: a lab's temporary exports must not quietly become a user's
    /// kept ones, or the reverse.
    pub fn open(root: impl Into<PathBuf>, purpose: ExportPurpose) -> Result<Self, EvalError> {
        let root = root.into();
        for partition in [None, Some(HELD_OUT)] {
            for dir in ["bundles", "runs", "comparisons", "cases"] {
                let path = partition.map_or_else(|| root.join(dir), |p| root.join(p).join(dir));
                std::fs::create_dir_all(&path).map_err(|e| io(&path, e))?;
            }
        }
        // An experiment's manifest names no held-out case, so manifests are
        // kept in one place.
        for dir in ["experiments", "regrets"] {
            let path = root.join(dir);
            std::fs::create_dir_all(&path).map_err(|e| io(&path, e))?;
        }
        let path = root.join("export.json");
        let wanted = Descriptor {
            format_version: 1,
            purpose,
            retention_class: purpose.retention_class(),
        };
        let descriptor = match std::fs::read(&path) {
            Ok(bytes) => {
                let recorded: Descriptor = serde_json::from_slice(&bytes)
                    .map_err(|e| EvalError::Encoding(e.to_string()))?;
                if recorded.purpose != purpose {
                    return Err(EvalError::PurposeMismatch {
                        recorded: format!("{:?}", recorded.purpose),
                    });
                }
                recorded
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let bytes = serde_json::to_vec_pretty(&wanted)
                    .map_err(|e| EvalError::Encoding(e.to_string()))?;
                std::fs::write(&path, bytes).map_err(|e| io(&path, e))?;
                wanted
            }
            Err(e) => return Err(io(&path, e)),
        };
        let index = std::sync::Arc::new(EvalStore::open(&root)?);
        Ok(Self {
            root,
            descriptor,
            clock: std::sync::Arc::new(oath_core::time::SystemClock),
            index,
        })
    }

    /// The same directory, stamping audit entries with `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: std::sync::Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Append one held-out decision to the evaluation store's audit.
    fn audit(
        &self,
        access: &TraceAccess,
        action: HeldOutAction,
        target: &str,
        case: Option<String>,
        outcome: HeldOutOutcome,
    ) -> Result<(), EvalError> {
        self.index.audit(&HeldOutAuditEntry {
            at: self.clock.now(),
            principal_id: access.principal_id(),
            purpose: access.held_out_purpose().map(str::to_owned),
            action,
            target: target.to_owned(),
            case,
            outcome,
        })?;
        Ok(())
    }

    /// The audit entries for the held-out cases `access`'s authority covers.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] without held-out authority, and
    /// [`EvalError::Store`] if the audit cannot be read.
    pub fn held_out_audit(
        &self,
        access: &TraceAccess,
    ) -> Result<Vec<HeldOutAuditEntry>, EvalError> {
        if !access.may_read_held_out() {
            return Err(EvalError::NotFound);
        }
        Ok(self.index.audit_for(&covered(access))?)
    }

    /// Now, by the directory's clock.
    #[must_use]
    pub fn now(&self) -> oath_core::time::Timestamp {
        self.clock.now()
    }

    /// The directory itself.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The evaluation store this directory indexes its records in.
    #[must_use]
    pub fn index(&self) -> &EvalStore {
        &self.index
    }

    /// The retention class this directory is kept under.
    #[must_use]
    pub const fn retention_class(&self) -> RetentionClass {
        self.descriptor.retention_class
    }

    fn path(&self, placement: &Placement, dir: &str, id: &str) -> PathBuf {
        let name = format!("{}.json", file_name(id));
        match placement {
            Placement::Search => self.root.join(dir).join(name),
            Placement::HeldOut { .. } if dir == "cases" => {
                self.root.join(HELD_OUT).join(dir).join(name)
            }
            Placement::HeldOut { case_id, version } => self
                .root
                .join(HELD_OUT)
                .join(dir)
                .join(file_name(&case_key(case_id, *version)))
                .join(name),
        }
    }

    fn write<T: Serialize>(
        &self,
        placement: &Placement,
        dir: &str,
        id: &str,
        value: &T,
    ) -> Result<(), EvalError> {
        let path = self.path(placement, dir, id);
        if path.exists() {
            // The same identity is the same record: an identity is derived from
            // everything a metadata reader sees, and a second write of it is a
            // second write of the same export.
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        }
        let bytes =
            serde_json::to_vec_pretty(value).map_err(|e| EvalError::Encoding(e.to_string()))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, bytes).map_err(|e| io(&tmp, e))?;
        std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
        Ok(())
    }

    /// Read a record from whichever partition holds it.
    ///
    /// Held-out material is returned only for a case the caller's run-scoped
    /// authority covers. Anything else held-out is refused exactly as if it
    /// were absent, and the refusal is audited; so is every grant.
    fn read<T: DeserializeOwned>(
        &self,
        access: &TraceAccess,
        action: HeldOutAction,
        dir: &str,
        id: &str,
    ) -> Result<(T, Placement), EvalError> {
        let parse = |path: &Path| -> Result<Option<T>, EvalError> {
            match std::fs::read(path) {
                Ok(bytes) => serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|e| EvalError::Encoding(e.to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(io(path, e)),
            }
        };
        if let Some(value) = parse(&self.path(&Placement::Search, dir, id))? {
            return Ok((value, Placement::Search));
        }

        // Held-out: first under each case the caller's authority covers.
        for (case_id, version) in access.held_out_cases() {
            let placement = Placement::HeldOut {
                case_id: case_id.clone(),
                version,
            };
            if dir == "cases" && id != case_key(&case_id, version) {
                continue;
            }
            if let Some(value) = parse(&self.path(&placement, dir, id))? {
                self.audit(
                    access,
                    action,
                    id,
                    Some(case_key(&case_id, version)),
                    HeldOutOutcome::Granted,
                )?;
                return Ok((value, placement));
            }
        }

        // Then anywhere else held-out, only to record that it was refused.
        let refused = if dir == "cases" {
            self.root
                .join(HELD_OUT)
                .join(dir)
                .join(format!("{}.json", file_name(id)))
                .exists()
                .then(|| id.to_owned())
        } else {
            let parent = self.root.join(HELD_OUT).join(dir);
            let mut found = None;
            if let Ok(entries) = std::fs::read_dir(&parent) {
                for entry in entries.flatten() {
                    if entry
                        .path()
                        .join(format!("{}.json", file_name(id)))
                        .exists()
                    {
                        found = decoded_name(&entry.file_name().to_string_lossy());
                        break;
                    }
                }
            }
            found
        };
        if let Some(case) = refused {
            self.audit(access, action, id, Some(case), HeldOutOutcome::Refused)?;
        }
        Err(EvalError::NotFound)
    }

    /// Store a case of the project's corpus, in its set's partition, and
    /// index it.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] if another case already has its id and
    /// version, and [`EvalError::Io`], [`EvalError::Encoding`] or
    /// [`EvalError::Store`] if it cannot be kept.
    pub fn save_case(&self, case: &EvalCase) -> Result<(), EvalError> {
        self.save_case_from(case, CaseOrigin::Corpus)
    }

    /// Store a case from `origin`, in its set's partition, and index it.
    ///
    /// The index is written first: a case is immutable by its id and version,
    /// and the index is what refuses a second case under the same pair, so a
    /// refused case leaves no file behind.
    ///
    /// # Errors
    ///
    /// As [`Self::save_case`].
    pub fn save_case_from(&self, case: &EvalCase, origin: CaseOrigin) -> Result<(), EvalError> {
        let entry = EvalCaseEntry {
            case_id: case.id.clone(),
            version: case.version,
            set: case.set,
            category: case.category.clone(),
            origin,
            content_digest: digest_of(case)?,
            recorded_at: self.clock.now(),
        };
        match self.index.record_case(&entry) {
            Ok(_) => {}
            Err(oath_store::StoreError::AlreadyExists { .. }) => {
                return Err(EvalError::Case(format!(
                    "another case is already recorded as {}",
                    case_key(&case.id, case.version)
                )));
            }
            Err(e) => return Err(e.into()),
        }
        self.write(
            &Placement::of(case),
            "cases",
            &case_key(&case.id, case.version),
            case,
        )
    }

    /// The cases `access` may know about: every search case, and held-out
    /// cases only under evaluator authority. Descriptors only; the content is
    /// read with [`Self::open_case`].
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] or [`EvalError::Encoding`].
    pub fn list_cases(&self, access: &TraceAccess) -> Result<Vec<CaseDescriptor>, EvalError> {
        if access.visibility() == oath_telemetry::redaction::TraceVisibility::Off {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let dir = self.root.join("cases");
        for entry in std::fs::read_dir(&dir).map_err(|e| io(&dir, e))? {
            let path = entry.map_err(|e| io(&dir, e))?.path();
            if path.extension().is_some_and(|e| e == "json") {
                let bytes = std::fs::read(&path).map_err(|e| io(&path, e))?;
                let case: EvalCase = serde_json::from_slice(&bytes)
                    .map_err(|e| EvalError::Encoding(e.to_string()))?;
                out.push(case.descriptor());
            }
        }
        // Held-out cases only as far as the caller's run-scoped authority
        // reaches, each lookup audited.
        for (id, version) in access.held_out_cases() {
            if let Ok((case, _)) = self.read::<EvalCase>(
                access,
                HeldOutAction::List,
                "cases",
                &case_key(&id, version),
            ) {
                out.push(case.descriptor());
            }
        }
        out.sort_by(|a, b| (&a.id, a.version).cmp(&(&b.id, b.version)));
        Ok(out)
    }

    /// A case, if `access` may read it.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] if there is no such case, or it is
    /// held-out and `access` lacks evaluator authority; the two look the same.
    pub fn open_case(
        &self,
        access: &TraceAccess,
        id: &str,
        version: u32,
    ) -> Result<EvalCase, EvalError> {
        if access.visibility() == oath_telemetry::redaction::TraceVisibility::Off {
            return Err(EvalError::NotFound);
        }
        let (case, _): (EvalCase, _) = self.read(
            access,
            HeldOutAction::OpenCase,
            "cases",
            &case_key(id, version),
        )?;
        // The file is named by the key, but the case is what it says it is.
        if case.id != id || case.version != version {
            return Err(EvalError::Integrity {
                what: "eval case".to_owned(),
            });
        }
        Ok(case)
    }

    /// Whether any held-out material is kept here.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] if the partition cannot be read.
    pub fn holds_held_out(&self) -> Result<bool, EvalError> {
        for dir in ["cases", "runs", "bundles", "comparisons"] {
            let path = self.root.join(HELD_OUT).join(dir);
            let mut entries = std::fs::read_dir(&path).map_err(|e| io(&path, e))?;
            if entries.next().is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Record a held-out run's start, or its refusal, in the audit log.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] or [`EvalError::Encoding`] if the log cannot
    /// be written.
    pub fn audit_run(
        &self,
        access: &TraceAccess,
        case: &EvalCase,
        run_name: &str,
        granted: bool,
    ) -> Result<(), EvalError> {
        self.audit(
            access,
            HeldOutAction::Run,
            run_name,
            Some(case_key(&case.id, case.version)),
            if granted {
                HeldOutOutcome::Granted
            } else {
                HeldOutOutcome::Refused
            },
        )
    }

    /// Seal `bundle` and store it.
    ///
    /// Its identity is the digest of its metadata-only form, and its body
    /// digest covers everything, for integrity. An identity every reader sees
    /// therefore confirms nothing a reader's level withholds.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] or [`EvalError::Encoding`].
    pub fn save_bundle(
        &self,
        bundle: &TraceBundle,
        placement: &Placement,
    ) -> Result<TraceBundle, EvalError> {
        let mut sealed = bundle.unsealed();
        sealed.id = TraceBundleId::from_digest(&digest_of(&sealed.identity_form())?);
        sealed.body_digest = Evidence::Present(digest_of(&bundle.unsealed())?);
        self.write(placement, "bundles", sealed.id.as_str(), &sealed)?;
        Ok(sealed)
    }

    /// A stored bundle exactly as written, after checking it matches its name.
    ///
    /// Not public: a bundle is only ever handed to a reader through
    /// [`Self::open_bundle`], which applies that reader's access.
    fn load_bundle(
        &self,
        access: &TraceAccess,
        id: &TraceBundleId,
    ) -> Result<TraceBundle, EvalError> {
        let (bundle, _): (TraceBundle, _) =
            self.read(access, HeldOutAction::OpenBundle, "bundles", id.as_str())?;
        let expected = TraceBundleId::from_digest(&digest_of(&bundle.identity_form())?);
        let body = digest_of(&bundle.unsealed())?;
        if &bundle.id != id || expected != *id || bundle.body_digest.present() != Some(&body) {
            return Err(EvalError::Integrity {
                what: "trace bundle".to_owned(),
            });
        }
        Ok(bundle)
    }

    /// A bundle as `access` may see it now.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] when the bundle does not exist, its
    /// session no longer does, or `access` may not discover it: the three are
    /// indistinguishable to the caller. Returns [`EvalError::Integrity`] if the
    /// file does not match its identity.
    pub fn open_bundle(
        &self,
        store: &ReadOnlyStore,
        access: &TraceAccess,
        id: &TraceBundleId,
    ) -> Result<TraceBundle, EvalError> {
        let stored = self.load_bundle(access, id)?;
        let Some(session) = store.session(stored.source.session_id)? else {
            return Err(EvalError::NotFound);
        };
        let mut view = stored
            .view(access, session.principal_id)
            .map_err(|_| EvalError::NotFound)?;

        // A purge reaches the export too.
        let present = store.existing_events(&view.event_ids())?;
        view.retain_events(&present);

        // Retention reaches it as well. The reference and its digest stay,
        // them; the state says the bytes are gone.
        let mut newly_missing = Vec::new();
        for artifact in &mut view.source_integrity.artifacts {
            let (_, state) = store.artifact_state(artifact.artifact_id)?;
            if state != artifact.state {
                artifact.state = state;
                newly_missing.push((artifact.artifact_id, state));
            }
        }
        for (artifact_id, state) in newly_missing {
            let gap = match state {
                ArtifactState::Available => continue,
                ArtifactState::Unavailable => Gap::ArtifactUnavailable { artifact_id },
                ArtifactState::DigestMismatch => Gap::ArtifactDigestMismatch { artifact_id },
            };
            if !view.source_integrity.gaps.contains(&gap) {
                view.source_integrity.gaps.push(gap);
            }
            view.access.content_completeness = Completeness::Partial;
        }
        Ok(view)
    }

    /// The content `handle` points at, if `access` may read it now.
    ///
    /// A bundle's existence grants nothing here. The handle must be one the
    /// bundle names; the reader's level must admit the content's classification
    /// as exported *and* as catalogued now; the source must still exist; and the
    /// bytes must match the digest the bundle recorded. What is returned is text
    /// with every credential the secret gate's patterns know replaced, whatever
    /// the reader's level.
    ///
    /// # Errors
    ///
    /// Returns a [`ContentError`], never content, on any failure, and
    /// [`ContentError::NotFound`] for store failures too, so a failure cannot be
    /// used to probe what exists.
    pub fn read_content(
        &self,
        store: &ReadOnlyStore,
        access: &TraceAccess,
        bundle_id: &TraceBundleId,
        handle: &ContentHandle,
    ) -> Result<Vec<u8>, ContentError> {
        let bundle = self
            .open_bundle(store, access, bundle_id)
            .map_err(|_| ContentError::NotFound)?;
        if !bundle.content_handles().contains(&handle) {
            return Err(ContentError::NotFound);
        }
        let level = bundle.access.visibility;
        let readable = |s| access.may_read(s) && level.may_emit(s);
        if !readable(handle.sensitivity) {
            return Err(ContentError::Withheld);
        }
        match &handle.locator {
            ContentLocator::Inline => {
                let event = store
                    .event(handle.event_id)
                    .map_err(|_| ContentError::NotFound)?
                    .ok_or(ContentError::Unavailable)?;
                let content = match &event.payload {
                    DomainEvent::ToolCallRequested(e) => &e.arguments,
                    DomainEvent::OperationCompleted(e) => &e.observation,
                    DomainEvent::AssistantMessageCompleted(e) => &e.content,
                    DomainEvent::UserMessageReceived(e) => &e.content,
                    DomainEvent::TurnMessageReceived(e) => &e.message.content,
                    _ => return Err(ContentError::Integrity),
                };
                match content {
                    ContentRef::Inline { text, .. } => Ok(exported(text.as_bytes())),
                    // The bundle recorded this as inline; the ledger now says
                    // otherwise. Report the mismatch rather than follow it.
                    ContentRef::Artifact { .. } => Err(ContentError::Integrity),
                }
            }
            ContentLocator::Artifact {
                artifact_id,
                digest,
            } => {
                // A working-memory note is never shown outside its agent's
                // own compilation, a trace included.
                if store
                    .holds_note(*artifact_id)
                    .map_err(|_| ContentError::NotFound)?
                {
                    return Err(ContentError::Withheld);
                }
                if store
                    .event(handle.event_id)
                    .map_err(|_| ContentError::NotFound)?
                    .is_none()
                {
                    return Err(ContentError::Unavailable);
                }
                let (meta, state) = store
                    .artifact_state(*artifact_id)
                    .map_err(|_| ContentError::NotFound)?;
                let meta = meta.ok_or(ContentError::Unavailable)?;
                // Classification is re-read: an artifact reclassified upwards
                // since export is read at its new classification.
                if !readable(meta.sensitivity.inherit(handle.sensitivity)) {
                    return Err(ContentError::Withheld);
                }
                match state {
                    ArtifactState::Available => {}
                    ArtifactState::Unavailable => return Err(ContentError::Unavailable),
                    ArtifactState::DigestMismatch => return Err(ContentError::Integrity),
                }
                if digest.present().map(String::as_str) != Some(meta.digest.to_string().as_str()) {
                    return Err(ContentError::Integrity);
                }
                store
                    .artifact_bytes(*artifact_id)
                    .map(|bytes| exported(&bytes))
                    .map_err(|_| ContentError::Unavailable)
            }
        }
    }

    /// Seal and store a run record, given the bundle it was exported with.
    ///
    /// Its identity is the digest of the record as a metadata-only reader of
    /// that bundle would see it, so it confirms nothing a narrower reader is
    /// not shown; its body digest covers the record as stored.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] or [`EvalError::Encoding`], and
    /// [`EvalError::Store`] if its case was never saved here.
    pub fn save_run(
        &self,
        run: &EvalRunRecord,
        bundle: &TraceBundle,
        lab: &str,
    ) -> Result<EvalRunRecord, EvalError> {
        let mut sealed = run.unsealed();
        sealed.id = EvalRunId::from_digest(&digest_of(&run.identity_form(&metadata_view(bundle)))?);
        sealed.body_digest = Evidence::Present(digest_of(&run.unsealed())?);
        let placement =
            Placement::from_parts(sealed.case_set, &sealed.case_id, sealed.case_version);
        self.write(&placement, "runs", sealed.id.as_str(), &sealed)?;
        self.index
            .record_run(&self.run_entry(&sealed, bundle, lab))?;
        Ok(sealed)
    }

    /// A run's index entry: the run as a metadata-only reader of its bundle
    /// sees it, so the index holds no verdict a narrower reader would be
    /// refused.
    fn run_entry(&self, run: &EvalRunRecord, bundle: &TraceBundle, lab: &str) -> EvalRunEntry {
        let seen = run.view(&metadata_view(bundle));
        EvalRunEntry {
            run_id: run.id.as_str().to_owned(),
            case_id: run.case_id.clone(),
            case_version: run.case_version,
            case_set: run.case_set,
            variant: run.variant.name.clone(),
            model_family: run.model.family(),
            run_mode: run.run_mode.kind(),
            turn_outcome: run.turn_outcome,
            verdict: Verdict::of_all(seen.oracle_results.iter().map(|r| r.verdict)),
            hard_gates_passed: run.hard_gates.iter().all(|g| g.verdict == Verdict::Pass),
            trace_bundle_id: run.trace_bundle_id.as_str().to_owned(),
            lab: lab.to_owned(),
            started_at: run.started_at,
            ended_at: run.ended_at,
            recorded_at: self.clock.now(),
        }
    }

    /// A run record as `access` may see it now.
    ///
    /// Its session, verdicts and evidence identities are trace metadata,
    /// letting a caller enumerate metadata it may not discover, so it is
    /// checked like a bundle. Its critical-context verdict and failure
    /// attribution are statements about context, so they are recomputed from
    /// the run's bundle as this reader may see it rather than returned as the
    /// runner computed them (`EvalRunRecord::view`).
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] when the run does not exist, its
    /// session no longer does, or `access` may not discover it, and
    /// [`EvalError::Integrity`] if the file does not match its identity.
    pub fn open_run(
        &self,
        store: &ReadOnlyStore,
        access: &TraceAccess,
        id: &EvalRunId,
    ) -> Result<EvalRunRecord, EvalError> {
        let run = self.load_run(access, id)?;
        let Some(session) = store.session(run.session_id)? else {
            return Err(EvalError::NotFound);
        };
        if !access.may_discover(session.principal_id, run.session_id) {
            return Err(EvalError::NotFound);
        }
        let bundle = self.open_bundle(store, access, &run.trace_bundle_id)?;
        let mut seen = run.view(&bundle);
        // A person's latest score decides a rubric oracle, for a reader who
        // may see what was scored: the view left it undecided below `FULL`.
        if bundle.access.visibility == oath_telemetry::redaction::TraceVisibility::Full {
            for score in self.index.scores_of(id.as_str(), &covered(access))? {
                if let Some(result) = usize::try_from(score.oracle_index)
                    .ok()
                    .and_then(|i| seen.oracle_results.get_mut(i))
                    .filter(|r| {
                        matches!(r.oracle, oath_telemetry::eval::Oracle::HumanRubric { .. })
                    })
                {
                    result.verdict = score.verdict;
                }
            }
        }
        Ok(seen)
    }

    /// Record `access`'s principal's score of the rubric oracle at
    /// `oracle_index` of run `id`.
    ///
    /// A person scores what they can see: the run must be readable at `FULL`
    /// by `access`, and the oracle must be a human rubric.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] if the run is not discoverable to
    /// `access`, and [`EvalError::Case`] if `access` is below `FULL`, the
    /// oracle is not a human rubric, or the verdict is not `PASS` or `FAIL`.
    pub fn score_rubric(
        &self,
        store: &ReadOnlyStore,
        access: &TraceAccess,
        id: &EvalRunId,
        oracle_index: u32,
        verdict: Verdict,
    ) -> Result<(), EvalError> {
        if access.visibility() != oath_telemetry::redaction::TraceVisibility::Full {
            return Err(EvalError::Case(
                "a rubric is scored by a reader who may see the run in full".to_owned(),
            ));
        }
        let run = self.open_run(store, access, id)?;
        let is_rubric = usize::try_from(oracle_index)
            .ok()
            .and_then(|i| run.oracle_results.get(i))
            .is_some_and(|r| matches!(r.oracle, oath_telemetry::eval::Oracle::HumanRubric { .. }));
        if !is_rubric {
            return Err(EvalError::Case(format!(
                "oracle {oracle_index} of the run is not a human rubric"
            )));
        }
        if verdict == Verdict::Unknown {
            return Err(EvalError::Case(
                "a score is PASS or FAIL: a person who cannot tell does not score".to_owned(),
            ));
        }
        self.index.record_score(&oath_core::eval::RubricScore {
            run_id: id.as_str().to_owned(),
            oracle_index,
            verdict,
            scored_by: access.principal_id(),
            scored_at: self.clock.now(),
        })?;
        Ok(())
    }

    /// The store of the lab that made run `id`, opened read-only, as the
    /// evaluation store names it. `None` for a run this caller may not
    /// discover, or one the index does not know.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Store`] if the lab's store cannot be opened.
    pub fn lab_store(
        &self,
        access: &TraceAccess,
        id: &EvalRunId,
    ) -> Result<Option<ReadOnlyStore>, EvalError> {
        let Some(entry) = self.index.run(id.as_str(), &covered(access))? else {
            return Ok(None);
        };
        let lab = Path::new(&entry.lab);
        // A lab is the export directory's own, or the one above a lab's own
        // `exports/`: nothing else.
        let plain = lab
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
        if !(entry.lab == ".." || (plain && lab.starts_with("labs"))) {
            return Err(EvalError::Integrity {
                what: "eval run's lab".to_owned(),
            });
        }
        Ok(Some(ReadOnlyStore::open_lab(&self.root.join(lab))?))
    }

    /// A stored run record exactly as written, after checking it matches its
    /// name. Not public, for the same reason as [`Self::load_bundle`].
    fn load_run(&self, access: &TraceAccess, id: &EvalRunId) -> Result<EvalRunRecord, EvalError> {
        let (run, _): (EvalRunRecord, _) =
            self.read(access, HeldOutAction::OpenRun, "runs", id.as_str())?;
        let bundle = self.load_bundle(access, &run.trace_bundle_id)?;
        let expected =
            EvalRunId::from_digest(&digest_of(&run.identity_form(&metadata_view(&bundle)))?);
        let body = digest_of(&run.unsealed())?;
        if &run.id != id || expected != *id || run.body_digest.present() != Some(&body) {
            return Err(EvalError::Integrity {
                what: "eval run".to_owned(),
            });
        }
        Ok(run)
    }

    /// Compare two stored runs as `access` may see them, and store the result.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] if either run's bundle is not
    /// discoverable to `access`.
    pub fn compare_runs(
        &self,
        store: &ReadOnlyStore,
        access: &TraceAccess,
        baseline: &EvalRunId,
        candidate: &EvalRunId,
    ) -> Result<RunComparison, EvalError> {
        self.compare_in(store, store, access, baseline, candidate)
    }

    /// Compare two stored runs, each read from its own lab's store, as
    /// `access` may see them, and store the result.
    ///
    /// # Errors
    ///
    /// As [`Self::compare_runs`].
    pub fn compare_in(
        &self,
        baseline_store: &ReadOnlyStore,
        candidate_store: &ReadOnlyStore,
        access: &TraceAccess,
        baseline: &EvalRunId,
        candidate: &EvalRunId,
    ) -> Result<RunComparison, EvalError> {
        let (comparison, set) =
            self.recompute(baseline_store, candidate_store, access, baseline, candidate)?;
        self.write(&set, "comparisons", comparison.id.as_str(), &comparison)?;
        self.index.record_comparison(&RunComparisonEntry {
            comparison_id: comparison.id.as_str().to_owned(),
            baseline_run_id: baseline.as_str().to_owned(),
            candidate_run_id: candidate.as_str().to_owned(),
            comparability: comparison.comparability.verdict.kind(),
            promotion: comparison.promotion.verdict,
            recorded_at: self.clock.now(),
        })?;
        Ok(comparison)
    }

    fn recompute(
        &self,
        baseline_store: &ReadOnlyStore,
        candidate_store: &ReadOnlyStore,
        access: &TraceAccess,
        baseline: &EvalRunId,
        candidate: &EvalRunId,
    ) -> Result<(RunComparison, Placement), EvalError> {
        let (b, c) = (
            self.open_run(baseline_store, access, baseline)?,
            self.open_run(candidate_store, access, candidate)?,
        );
        // A comparison involving held-out material is held-out material, kept
        // under the held-out run's case.
        let set = [&b, &c]
            .into_iter()
            .find(|r| r.case_set == CaseSet::HeldOut)
            .map_or(Placement::Search, |r| {
                Placement::from_parts(r.case_set, &r.case_id, r.case_version)
            });
        let bb = self.open_bundle(baseline_store, access, &b.trace_bundle_id)?;
        let cb = self.open_bundle(candidate_store, access, &c.trace_bundle_id)?;
        let mut comparison = compare(
            RunSide {
                run: &b,
                bundle: &bb,
            },
            RunSide {
                run: &c,
                bundle: &cb,
            },
        );
        // The identity comes from the same comparison made at METADATA, so it
        // reveals nothing any discovering reader does not already see.
        let (mb, mc) = (metadata_view(&bb), metadata_view(&cb));
        let (mrb, mrc) = (b.view(&mb), c.view(&mc));
        let metadata = compare(
            RunSide {
                run: &mrb,
                bundle: &mb,
            },
            RunSide {
                run: &mrc,
                bundle: &mc,
            },
        );
        comparison.id = ComparisonId::from_digest(&digest_of(&metadata.unsealed())?);
        comparison.body_digest = Evidence::Present(digest_of(&comparison.unsealed())?);
        Ok((comparison, set))
    }

    /// Two stored runs compared as `access` may see them, without keeping
    /// the comparison: an experiment's report reads its pairs this way.
    ///
    /// # Errors
    ///
    /// As [`Self::compare_runs`].
    pub(crate) fn comparison_of(
        &self,
        baseline_store: &ReadOnlyStore,
        candidate_store: &ReadOnlyStore,
        access: &TraceAccess,
        baseline: &EvalRunId,
        candidate: &EvalRunId,
    ) -> Result<RunComparison, EvalError> {
        Ok(self
            .recompute(baseline_store, candidate_store, access, baseline, candidate)?
            .0)
    }

    /// Keep an experiment's manifest and index it, before any trial runs.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Integrity`] if the manifest is not sealed by its
    /// own digest, [`EvalError::Store`] if the experiment was already
    /// recorded, and [`EvalError::Io`] or [`EvalError::Encoding`] if it
    /// cannot be kept.
    pub fn save_experiment(&self, manifest: &ExperimentManifest) -> Result<(), EvalError> {
        let expected = ExperimentId::from_digest(&digest_of(&manifest.unsealed())?);
        if expected != manifest.id {
            return Err(EvalError::Integrity {
                what: "experiment manifest".to_owned(),
            });
        }
        self.write(
            &Placement::Search,
            "experiments",
            manifest.id.as_str(),
            manifest,
        )?;
        self.index
            .record_experiment(&manifest.entry(self.clock.now()))?;
        Ok(())
    }

    /// Forget the lab at `lab`, relative to this directory: `labs/<name>`,
    /// a mining or proposing lab, `mining/<name>` or `proposer/<name>`, or a
    /// live judge's store, `judges/<deployment>`, which keeps what it was
    /// shown of every run it judged. Its own store goes, and with it every word its runs held:
    /// bundles and run records hold handles, never content, so what stays is metadata, its runs
    /// reading as removed at their source, their digests kept. The index and the held-out audit are
    /// unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] for no such lab, [`EvalError::Case`]
    /// for a path that is not one, and [`EvalError::Io`] if it cannot be
    /// removed.
    pub fn forget_lab(&self, lab: &str) -> Result<(), EvalError> {
        let path = Path::new(lab);
        let parts: Vec<_> = path.components().collect();
        let plain = parts
            .iter()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
        let under = parts
            .first()
            .and_then(|c| c.as_os_str().to_str())
            .is_some_and(|first| matches!(first, "labs" | "mining" | "proposer" | "judges"));
        if !plain || parts.len() != 2 || !under {
            return Err(EvalError::Case(format!(
                "`{lab}` is not a lab: labs/<name>, mining/<name>, proposer/<name> or \
                 judges/<deployment>"
            )));
        }
        let dir = self.root.join(path);
        if !dir.join(oath_store::paths::DATABASE_FILE).exists() {
            return Err(EvalError::NotFound);
        }
        std::fs::remove_dir_all(&dir).map_err(|e| io(&dir, e))
    }

    /// Forget what the evaluation store holds of `session_id`: its mining
    /// findings, each draft made from them alone with its file and the
    /// person's decision on it, and the mining lab of every draft that read
    /// them; a draft whose other findings remain keeps them, its file
    /// rewritten without the session's, its exemplar one of its own, and
    /// the eval agent's account, which may describe the session, removed. A
    /// case the person accepted from a removed draft is theirs, and kept.
    ///
    /// What `oath eval forget --session` does, and a session's deletion
    /// does after it commits. The files go first and the store's rows last,
    /// so a run stopped between them is finished by running it again: the
    /// rows still say which drafts the session reached.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] or [`EvalError::Encoding`] if a file cannot
    /// be removed or rewritten, and [`EvalError::Store`] if the store
    /// cannot; what is left is finished by running it again.
    pub fn forget_session(
        &self,
        session_id: oath_core::ids::SessionId,
    ) -> Result<oath_core::mining::EvaluationForgotten, EvalError> {
        let session = session_id.to_string();
        let mut labs = 0_u64;
        for draft in self.index.drafts_drawing_on(&session)? {
            let lab = self.root.join("mining").join(&draft.draft_id);
            if lab.exists() {
                std::fs::remove_dir_all(&lab).map_err(|e| io(&lab, e))?;
                labs += 1;
            }
            let file = self
                .root
                .join("drafts")
                .join(format!("{}.json", draft.draft_id));
            if draft.kept.is_empty() {
                match std::fs::remove_file(&file) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io(&file, e)),
                }
                continue;
            }
            let mut body = match self.load_draft(&draft.draft_id) {
                Ok(body) => body,
                Err(EvalError::NotFound) => continue,
                Err(other) => return Err(other),
            };
            body.findings.retain(|f| f.session_id != session);
            if !body.findings.iter().any(|f| f.finding_id == body.exemplar) {
                // The most telling finding left, as a skeleton chooses one.
                body.exemplar = body
                    .findings
                    .iter()
                    .max_by(|a, b| {
                        a.count
                            .cmp(&b.count)
                            .then(a.recorded_at.cmp(&b.recorded_at))
                    })
                    .map(|f| f.finding_id.clone())
                    .unwrap_or_default();
            }
            if body.summary.take().is_some() {
                body.note = Some(
                    "a session it was drafted from was deleted, and the eval agent's account, \
                     which read it, was removed with it"
                        .to_owned(),
                );
            }
            self.save_draft(&body)?;
        }
        // The files are done and the rows not yet: running this again
        // finishes it, each file's change being already made.
        oath_core::failpoint!("evaluation.files_forgotten");
        let mut forgotten = self.index.forget_session(&session)?;
        forgotten.labs_removed = labs;
        Ok(forgotten)
    }

    /// What [`Self::forget_session`] would remove, removing nothing: what a
    /// deletion's preview says of the evaluation store.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Store`] if the store cannot be read.
    pub fn forgetting_session(
        &self,
        session_id: oath_core::ids::SessionId,
    ) -> Result<oath_core::mining::EvaluationForgotten, EvalError> {
        let session = session_id.to_string();
        let mut out = oath_core::mining::EvaluationForgotten {
            findings: self.index.findings_of_session(&session)?,
            ..Default::default()
        };
        for draft in self.index.drafts_drawing_on(&session)? {
            if self.root.join("mining").join(&draft.draft_id).exists() {
                out.labs_removed += 1;
            }
            if draft.kept.is_empty() {
                out.drafts_removed += 1;
                if draft.decision == Some(oath_core::mining::DraftDecision::Accepted) {
                    out.cases_kept += 1;
                }
            } else {
                out.drafts_kept += 1;
            }
        }
        Ok(out)
    }

    /// Keep a mining draft's body as a file beside the store, once. It holds
    /// references and no content.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Io`] or [`EvalError::Encoding`] if it cannot be
    /// kept.
    pub fn save_draft(&self, body: &super::mining::DraftBody) -> Result<(), EvalError> {
        let dir = self.root.join("drafts");
        std::fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
        let path = dir.join(format!("{}.json", body.draft_id));
        let bytes =
            serde_json::to_vec_pretty(body).map_err(|e| EvalError::Encoding(e.to_string()))?;
        std::fs::write(&path, bytes).map_err(|e| io(&path, e))
    }

    /// A mining draft's body.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] for a draft not kept here.
    pub fn load_draft(&self, draft_id: &str) -> Result<super::mining::DraftBody, EvalError> {
        if !draft_id.starts_with("case-draft_")
            || !draft_id[11..].chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(EvalError::NotFound);
        }
        let path = self.root.join("drafts").join(format!("{draft_id}.json"));
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(EvalError::NotFound),
            Err(e) => return Err(io(&path, e)),
        };
        serde_json::from_slice(&bytes).map_err(|e| EvalError::Encoding(e.to_string()))
    }

    /// An experiment's manifest, after checking it matches its identity.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] for an experiment not kept here, and
    /// [`EvalError::Integrity`] if the file does not match its identity.
    pub fn load_experiment(&self, id: &ExperimentId) -> Result<ExperimentManifest, EvalError> {
        let path = self.path(&Placement::Search, "experiments", id.as_str());
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(EvalError::NotFound);
            }
            Err(e) => return Err(io(&path, e)),
        };
        let manifest: ExperimentManifest =
            serde_json::from_slice(&bytes).map_err(|e| EvalError::Encoding(e.to_string()))?;
        if &manifest.id != id || ExperimentId::from_digest(&digest_of(&manifest.unsealed())?) != *id
        {
            return Err(EvalError::Integrity {
                what: "experiment manifest".to_owned(),
            });
        }
        Ok(manifest)
    }

    /// Seal and keep a routing regret study, and index it with its runs.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Store`] for a study already recorded, or one
    /// naming a run not recorded, and [`EvalError::Io`] or
    /// [`EvalError::Encoding`] if it cannot be kept.
    pub fn save_regret(
        &self,
        regret: &RoutingRegret,
        run_id: &EvalRunId,
    ) -> Result<RoutingRegret, EvalError> {
        let mut sealed = regret.unsealed();
        sealed.id = RegretId::from_digest(&digest_of(&regret.unsealed())?);
        self.write(&Placement::Search, "regrets", sealed.id.as_str(), &sealed)?;
        let id = sealed.id.as_str().to_owned();
        self.index.record_regret(
            &oath_core::eval::RoutingRegretEntry {
                regret_id: id.clone(),
                run_id: run_id.as_str().to_owned(),
                case_id: sealed.case_id.clone(),
                case_version: sealed.case_version,
                selected_deployment: sealed.selected.clone(),
                best_deployment: sealed.best.clone(),
                alternatives: u32::try_from(sealed.routes.len().saturating_sub(1))
                    .unwrap_or(u32::MAX),
                regret_ppm: sealed.regret_ppm,
                recorded_at: self.clock.now(),
            },
            &sealed
                .routes
                .iter()
                .skip(1)
                .map(|r| oath_core::eval::RoutingRegretRunEntry {
                    regret_id: id.clone(),
                    deployment: r.outcome.deployment.clone(),
                    run_id: r.outcome.run_id.as_str().to_owned(),
                })
                .collect::<Vec<_>>(),
        )?;
        Ok(sealed)
    }

    /// A routing regret study, after checking it matches its identity.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] for a study not kept here, and
    /// [`EvalError::Integrity`] for a file that does not match its identity.
    pub fn load_regret(&self, id: &RegretId) -> Result<RoutingRegret, EvalError> {
        let path = self.path(&Placement::Search, "regrets", id.as_str());
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(EvalError::NotFound);
            }
            Err(e) => return Err(io(&path, e)),
        };
        let regret: RoutingRegret =
            serde_json::from_slice(&bytes).map_err(|e| EvalError::Encoding(e.to_string()))?;
        if &regret.id != id || RegretId::from_digest(&digest_of(&regret.unsealed())?) != *id {
            return Err(EvalError::Integrity {
                what: "routing regret".to_owned(),
            });
        }
        Ok(regret)
    }

    /// A stored comparison as `access` may see it now.
    ///
    /// The stored file is used only to find the two runs and to say whether
    /// anything has changed. What is returned is recomputed from the bundles as
    /// this reader may see them, so a narrower reader, or a reader after a
    /// deletion, never receives what the stored copy held.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::NotFound`] if the comparison does not exist or
    /// either bundle is not discoverable to `access`, and
    /// [`EvalError::Integrity`] if the file does not match its identity.
    pub fn open_comparison(
        &self,
        store: &ReadOnlyStore,
        access: &TraceAccess,
        id: &ComparisonId,
    ) -> Result<OpenedComparison, EvalError> {
        let (stored, _): (RunComparison, _) = self.read(
            access,
            HeldOutAction::OpenComparison,
            "comparisons",
            id.as_str(),
        )?;
        let body = digest_of(&stored.unsealed())?;
        if &stored.id != id || stored.body_digest.present() != Some(&body) {
            return Err(EvalError::Integrity {
                what: "run comparison".to_owned(),
            });
        }
        let (current, _) = self.recompute(
            store,
            store,
            access,
            &stored.sides.baseline.eval_run_id,
            &stored.sides.candidate.eval_run_id,
        )?;
        Ok(OpenedComparison {
            matches_stored: (current.visibility == stored.visibility)
                .then(|| current.body_digest == stored.body_digest),
            comparison: current,
        })
    }
}

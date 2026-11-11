//! A scan's state and a span's change list, as the restore store keeps
//! them.
//!
//! A **state** is every entry a scan recorded, by path. A folder's first
//! scan stores it whole; every later one stores what changed since the
//! scan before, each changed path's new entry or its removal, and stores it
//! whole again once the differences since the last whole one hold more
//! entries than half of it ([`next_blob`]). A **change list** is a closed
//! restore point's: for each path its span changed, the entry found, the
//! entry left and who could have made the change.
//!
//! Both are canonical JSON, one blob each: their entries sorted by path,
//! each once, every field in a fixed order, so the same state is always
//! the same bytes and the same digest. Neither is an artifact: no event
//! names one, and they go with the restore store's rows.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use oath_core::artifact::ContentDigest;
use oath_core::restore::{
    ChangeCounts, ChangeListEntry, EntryKind, EntryState, ScanEntry, WorkspaceScan,
};

use crate::error::{StoreError, StoreResult};

/// The form a state's or a change list's blob is written in, which reading
/// one checks: a later build that changes it moves this, and an earlier
/// one refuses what it cannot read rather than reading it wrong.
pub const BLOB_FORMAT: u32 = 1;

/// Every entry a scan recorded, by path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanState {
    entries: BTreeMap<String, EntryState>,
}

/// What changed between two states: each path's new entry, and the paths
/// gone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateDifference {
    /// Each path added or changed, with the entry it has now.
    pub changed: BTreeMap<String, EntryState>,
    /// Each path gone.
    pub removed: BTreeSet<String>,
}

impl StateDifference {
    /// How many entries it holds, changed and removed: what the rule for
    /// writing a state whole again counts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.changed.len() + self.removed.len()
    }

    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The content `entry` holds in the restore store, if any: a regular
/// file's digest when its content was kept. A file not kept, for whatever
/// reason, holds nothing there, and a secret never carries a digest.
#[must_use]
pub fn held(entry: &EntryState) -> Option<&ContentDigest> {
    match (entry.kind, entry.not_kept, entry.digest.as_ref()) {
        (EntryKind::File, None, Some(digest)) => Some(digest),
        _ => None,
    }
}

impl ScanState {
    /// An empty state: a folder with nothing in it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A state of `entries`, each validated and each path once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Domain`] for an entry that does not hold
    /// together, and for a path named twice.
    pub fn from_entries(entries: impl IntoIterator<Item = ScanEntry>) -> StoreResult<Self> {
        let mut state = Self::new();
        for entry in entries {
            entry.validate()?;
            if state.entries.contains_key(&entry.path) {
                return Err(twice());
            }
            state.entries.insert(entry.path, entry.state);
        }
        Ok(state)
    }

    /// Record `entry`, validated, in place of what its path held.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Domain`] for an entry that does not hold
    /// together.
    pub fn insert(&mut self, entry: ScanEntry) -> StoreResult<()> {
        entry.validate()?;
        self.entries.insert(entry.path, entry.state);
        Ok(())
    }

    /// What the state holds at `path`.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&EntryState> {
        self.entries.get(path)
    }

    /// Every path and its entry, in path order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &EntryState)> {
        self.entries
            .iter()
            .map(|(path, entry)| (path.as_str(), entry))
    }

    /// How many entries it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// What changed from this state to `newer`: every path whose entry
    /// differs in anything, a file's identity included, since the next
    /// scan reuses a file's content by its identity.
    #[must_use]
    pub fn difference(&self, newer: &Self) -> StateDifference {
        let mut out = StateDifference::default();
        for (path, entry) in &newer.entries {
            if self.entries.get(path) != Some(entry) {
                out.changed.insert(path.clone(), entry.clone());
            }
        }
        for path in self.entries.keys() {
            if !newer.entries.contains_key(path) {
                out.removed.insert(path.clone());
            }
        }
        out
    }

    /// This state with `difference` applied.
    pub fn apply(&mut self, difference: &StateDifference) {
        for path in &difference.removed {
            self.entries.remove(path);
        }
        for (path, entry) in &difference.changed {
            self.entries.insert(path.clone(), entry.clone());
        }
    }

    /// How many paths hold each content the restore store keeps for this
    /// state: its `holders`.
    #[must_use]
    pub fn held(&self) -> BTreeMap<ContentDigest, u64> {
        let mut out: BTreeMap<ContentDigest, u64> = BTreeMap::new();
        for entry in self.entries.values() {
            if let Some(digest) = held(entry) {
                *out.entry(digest.clone()).or_default() += 1;
            }
        }
        out
    }

    /// How `holders` moves from this state to `newer`, each content by how
    /// many more paths hold it, or fewer, in digest order and leaving out
    /// those that do not move: what a scan's commit records with
    /// [`crate::StateMutation::HoldRestoreContents`].
    #[must_use]
    pub fn holder_changes(&self, newer: &Self) -> Vec<(ContentDigest, i64)> {
        let (before, after) = (self.held(), newer.held());
        let mut moved: BTreeMap<ContentDigest, i64> = BTreeMap::new();
        for (digest, n) in &after {
            *moved.entry(digest.clone()).or_default() += i64::try_from(*n).unwrap_or(i64::MAX);
        }
        for (digest, n) in &before {
            *moved.entry(digest.clone()).or_default() -= i64::try_from(*n).unwrap_or(i64::MAX);
        }
        moved.into_iter().filter(|(_, delta)| *delta != 0).collect()
    }
}

fn twice() -> StoreError {
    StoreError::Domain(oath_core::error::DomainError::Malformed {
        field: "scan_state",
        reason: "a state names each path once, in order",
    })
}

/// A state's blob, as it is stored: whole, or a difference from the scan
/// before.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateBlob {
    format: u32,
    whole: bool,
    entries: Vec<ScanEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removed: Vec<String>,
}

/// What a state's blob holds once read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateBlobContent {
    /// The whole state.
    Whole(ScanState),
    /// What changed since the scan before.
    Difference(StateDifference),
}

fn entries_of<'a>(entries: impl Iterator<Item = (&'a String, &'a EntryState)>) -> Vec<ScanEntry> {
    entries
        .map(|(path, state)| ScanEntry {
            path: path.clone(),
            state: state.clone(),
        })
        .collect()
}

/// A whole state's blob.
///
/// # Panics
///
/// Never: every field serializes.
#[must_use]
pub fn encode_whole(state: &ScanState) -> Vec<u8> {
    serde_json::to_vec(&StateBlob {
        format: BLOB_FORMAT,
        whole: true,
        entries: entries_of(state.entries.iter()),
        removed: Vec::new(),
    })
    .expect("a state serializes")
}

/// A difference's blob.
///
/// # Panics
///
/// Never: every field serializes.
#[must_use]
pub fn encode_difference(difference: &StateDifference) -> Vec<u8> {
    serde_json::to_vec(&StateBlob {
        format: BLOB_FORMAT,
        whole: false,
        entries: entries_of(difference.changed.iter()),
        removed: difference.removed.iter().cloned().collect(),
    })
    .expect("a difference serializes")
}

/// Read a state's blob, refusing one in another form, one whose entries
/// are out of order, named twice or do not hold together, a whole one that
/// removes anything, and one that is not what its scan's row says it is.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] for a blob that is not a state, or
/// not the one its row describes.
pub fn decode_state(bytes: &[u8], scan: &WorkspaceScan) -> StoreResult<StateBlobContent> {
    let corrupt = |message: String| StoreError::corrupt("workspace_scans", "state_digest", message);
    let blob: StateBlob =
        serde_json::from_slice(bytes).map_err(|e| corrupt(format!("{}: {e}", scan.id)))?;
    if blob.format != BLOB_FORMAT {
        return Err(corrupt(format!(
            "{}: a state of form {}, and this build reads {BLOB_FORMAT}",
            scan.id, blob.format
        )));
    }
    if blob.whole != scan.whole {
        return Err(corrupt(format!(
            "{}: its state is not the form its row records",
            scan.id
        )));
    }
    if blob.whole && !blob.removed.is_empty() {
        return Err(corrupt(format!(
            "{}: a whole state removes nothing",
            scan.id
        )));
    }
    ordered(blob.entries.iter().map(|e| e.path.as_str())).map_err(|_| twice())?;
    ordered(blob.removed.iter().map(String::as_str)).map_err(|_| twice())?;
    let mut changed = BTreeMap::new();
    for entry in blob.entries {
        entry.validate()?;
        changed.insert(entry.path, entry.state);
    }
    if blob.whole {
        return Ok(StateBlobContent::Whole(ScanState { entries: changed }));
    }
    let removed: BTreeSet<String> = blob.removed.into_iter().collect();
    if removed.iter().any(|path| changed.contains_key(path)) {
        return Err(corrupt(format!(
            "{}: a path both changed and removed",
            scan.id
        )));
    }
    Ok(StateBlobContent::Difference(StateDifference {
        changed,
        removed,
    }))
}

/// Strictly increasing, so each path is named once.
fn ordered<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), ()> {
    let mut last: Option<&str> = None;
    for path in paths {
        if last.is_some_and(|before| before >= path) {
            return Err(());
        }
        last = Some(path);
    }
    Ok(())
}

/// The share of the last whole state past which the differences since it
/// make the next state whole again.
///
/// **Provisional**, number: past half, reading any scan's state costs at most
/// one and a half whole states.
pub const WHOLE_AGAIN_PAST: (u64, u64) = (1, 2);

/// What a folder's latest stored state is, as reading the sequence finds
/// it: what the next scan's difference is from, and what tells it whether
/// to store its state whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderState {
    /// The scan whose state it is.
    pub scan: WorkspaceScan,
    /// Its state.
    pub state: ScanState,
    /// The entries of the last whole state at or before it.
    pub whole_entries: u64,
    /// The entries every difference since that whole state holds, this
    /// scan's included.
    pub since_whole: u64,
    /// Whether a later scan of the folder stored no state (coverage
    /// `NONE`): the next scan's state is then whole, since no difference
    /// is from a scan with none.
    pub whole_next: bool,
}

/// How the next scan stores `state`, after `latest`: whole for a folder's
/// first, after a scan that stored none, or once the differences since
/// the last whole state, this one's included, hold more entries than
/// [`WHOLE_AGAIN_PAST`] of it; a difference otherwise. Returns whether it
/// is whole and its blob's bytes.
#[must_use]
pub fn next_blob(latest: Option<&FolderState>, state: &ScanState) -> (bool, Vec<u8>) {
    let Some(latest) = latest.filter(|latest| !latest.whole_next) else {
        return (true, encode_whole(state));
    };
    let difference = latest.state.difference(state);
    let since = latest.since_whole + difference.len() as u64;
    let (numerator, denominator) = WHOLE_AGAIN_PAST;
    if since.saturating_mul(denominator) > latest.whole_entries.saturating_mul(numerator) {
        (true, encode_whole(state))
    } else {
        (false, encode_difference(&difference))
    }
}

/// A change list's blob, as it is stored.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeListBlob {
    format: u32,
    changes: Vec<ChangeListEntry>,
}

/// A span's change list as one blob: each entry validated, sorted by path
/// and named once.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for an entry that is no change, or a
/// path named twice.
pub fn encode_change_list(changes: &[ChangeListEntry]) -> StoreResult<Vec<u8>> {
    let mut sorted: Vec<ChangeListEntry> = changes.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    ordered(sorted.iter().map(|c| c.path.as_str())).map_err(|_| twice())?;
    for change in &sorted {
        change.validate()?;
    }
    Ok(serde_json::to_vec(&ChangeListBlob {
        format: BLOB_FORMAT,
        changes: sorted,
    })
    .expect("a change list serializes"))
}

/// Read a change list's blob.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] for a blob that is not a change list.
pub fn decode_change_list(bytes: &[u8]) -> StoreResult<Vec<ChangeListEntry>> {
    let corrupt =
        |message: String| StoreError::corrupt("restore_points", "changes_digest", message);
    let blob: ChangeListBlob = serde_json::from_slice(bytes).map_err(|e| corrupt(e.to_string()))?;
    if blob.format != BLOB_FORMAT {
        return Err(corrupt(format!(
            "a change list of form {}, and this build reads {BLOB_FORMAT}",
            blob.format
        )));
    }
    ordered(blob.changes.iter().map(|c| c.path.as_str())).map_err(|_| twice())?;
    for change in &blob.changes {
        change.validate()?;
    }
    Ok(blob.changes)
}

/// A span's changes counted, each once by kind and once by writer: the
/// kind of the entry it left, or for a removal the kind it found
/// (**Provisional**, reading, [`ChangeCounts`]).
#[must_use]
pub fn change_counts(changes: &[ChangeListEntry]) -> ChangeCounts {
    let mut counts = ChangeCounts::default();
    for change in changes {
        if let Some(kind) = change
            .left
            .as_ref()
            .or(change.found.as_ref())
            .map(|e| e.kind)
        {
            *counts.by_kind.entry(kind).or_default() += 1;
        }
        *counts.by_writer.entry(change.writer).or_default() += 1;
    }
    counts
}

/// Each content a change list's found entries hold, once each, in digest
/// order: what undoing the span needs, which `restore_point_contents`
/// names.
#[must_use]
pub fn needed(changes: &[ChangeListEntry]) -> Vec<ContentDigest> {
    changes
        .iter()
        .filter_map(|change| change.found.as_ref().and_then(held))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::artifact::DigestAlgorithm;
    use oath_core::restore::{RestoreCoverage, WorkspaceScanStatus};

    fn file(path: &str, byte: u8) -> ScanEntry {
        ScanEntry {
            path: path.into(),
            state: EntryState {
                kind: EntryKind::File,
                mode: Some(0o644),
                size: Some(1),
                digest: Some(ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()),
                link_target: None,
                identity: None,
                not_kept: None,
            },
        }
    }

    fn scan(seq: u64, whole: bool) -> WorkspaceScan {
        WorkspaceScan {
            id: "scan_01920000-0000-7000-8000-000000000001".parse().unwrap(),
            workspace_id: "workspace_01920000-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            seq,
            whole,
            state_digest: None,
            status: WorkspaceScanStatus::Kept,
            coverage: RestoreCoverage::Whole,
            not_kept: BTreeMap::new(),
            entries: 0,
            stored_bytes: 0,
            taken_at: oath_core::Timestamp::UNIX_EPOCH,
        }
    }

    fn blob(whole: bool, entries: serde_json::Value, removed: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "format": BLOB_FORMAT, "whole": whole, "entries": entries, "removed": removed,
        }))
        .unwrap()
    }

    // A state's blob is read only as the form its scan's row records, in this
    // build's form, its entries in path order and each once, a whole one
    // removing nothing and a difference never changing and removing one path at
    // once.
    #[test]
    fn a_state_blob_is_read_only_as_the_form_its_row_records() {
        let state = ScanState::from_entries([file("a", 1), file("b", 2)]).unwrap();
        let whole = encode_whole(&state);
        assert_eq!(
            decode_state(&whole, &scan(1, true)).unwrap(),
            StateBlobContent::Whole(state.clone())
        );
        assert!(
            decode_state(&whole, &scan(2, false)).is_err(),
            "not a difference"
        );
        let difference = encode_difference(&ScanState::new().difference(&state));
        assert!(
            decode_state(&difference, &scan(1, true)).is_err(),
            "not whole"
        );

        let mut later = serde_json::from_slice::<serde_json::Value>(&whole).unwrap();
        later["format"] = serde_json::json!(BLOB_FORMAT + 1);
        assert!(decode_state(&serde_json::to_vec(&later).unwrap(), &scan(1, true)).is_err());

        let a = serde_json::to_value(file("a", 1)).unwrap();
        let b = serde_json::to_value(file("b", 2)).unwrap();
        for (entries, removed, whole) in [
            (serde_json::json!([b.clone(), a.clone()]), &[][..], true),
            (serde_json::json!([a.clone(), a.clone()]), &[][..], true),
            (serde_json::json!([a.clone()]), &["c"][..], true),
            (serde_json::json!([a.clone()]), &["a"][..], false),
            (serde_json::json!([]), &["c", "b"][..], false),
        ] {
            let bytes = blob(whole, entries.clone(), removed);
            assert!(
                decode_state(&bytes, &scan(2, whole)).is_err(),
                "{entries} removing {removed:?}"
            );
        }
        // A secret's digest never decodes into a state.
        let mut secret = serde_json::to_value(file("s", 3)).unwrap();
        secret["kind"] = serde_json::json!("SECRET");
        secret["not_kept"] = serde_json::json!("SECRET");
        assert!(
            decode_state(
                &blob(true, serde_json::json!([secret]), &[]),
                &scan(1, true)
            )
            .is_err()
        );
    }

    // The next state is whole for a folder's first scan and after one that
    // stored nothing, and once the differences since the last whole state, the
    // new one's included, hold more entries than half of it; a difference at
    // exactly half.
    #[test]
    fn a_state_is_whole_again_once_its_differences_pass_half() {
        let first = ScanState::from_entries((0..4).map(|n| file(&format!("f{n}"), n))).unwrap();
        assert!(next_blob(None, &first).0, "a folder's first");
        let latest = |since_whole, whole_next| FolderState {
            scan: scan(1, true),
            state: first.clone(),
            whole_entries: 4,
            since_whole,
            whole_next,
        };
        let mut two = first.clone();
        two.insert(file("f0", 9)).unwrap();
        two.insert(file("f1", 9)).unwrap();
        assert!(
            !next_blob(Some(&latest(0, false)), &two).0,
            "two of four: half"
        );
        let mut one = first.clone();
        one.insert(file("f0", 9)).unwrap();
        assert!(next_blob(Some(&latest(2, false)), &one).0, "three of four");
        assert!(
            !next_blob(Some(&latest(1, false)), &one).0,
            "two of four again"
        );
        assert!(
            next_blob(Some(&latest(0, true)), &one).0,
            "after one that stored none"
        );
        let (_, bytes) = next_blob(Some(&latest(0, false)), &one);
        assert_eq!(
            decode_state(&bytes, &scan(2, false)).unwrap(),
            StateBlobContent::Difference(first.difference(&one))
        );
    }
}

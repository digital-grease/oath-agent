//! Retention: what undo keeps of a folder, and what expires.
//!
//! **What is kept**, each bound the person's `[undo]` sets ([`Retention`]):
//! each session's latest `keep_turns` turns and restores, counted together,
//! every span of each; those taken within `keep_days`; and a folder's past
//! versions, the content its kept restore points need that its latest
//! state no longer holds, within `keep_bytes`, the oldest expiring first
//! past it. A turn or a restore expires whole, every span of it together,
//! judged by its first span's taking: a plan refuses a span `EXPIRED`, so
//! a turn half kept could be undone by nobody. A folder's present content
//! is bounded by its scan (`FOLDER_BOUND`), never by expiry.
//!
//! **Never expired**: a restore point still open, and every restore point
//! an unsettled journal names, its own, the one around its rollback and
//! those it reverses, with every span of their turns or restores. A host's
//! start needs each to complete or roll a restore back.
//!
//! **What a pass does** ([`RestoreStore::expire`]), one folder at a time,
//! under the folder's locks, which its caller holds, so no scan of the
//! folder is half recorded meanwhile:
//!
//! - each restore point past retention is `EXPIRED`, its row and its counts
//!   kept, as every event naming it still resolves to it; its change list's
//!   blob goes, and its rows in `restore_point_contents`;
//! - each scan's state before the whole state at or before the oldest
//!   anchor's opening scan goes, the anchors being the open restore points
//!   and the own and rollback points of an unsettled journal, whose states
//!   a close at a start and a rollback read; where there is none, the
//!   latest whole state is where what is kept starts; every difference
//!   after it is kept, so the folder's latest state and every anchor's are
//!   always readable. The scan's row is kept, `EXPIRED`;
//! - each content no path holds, no kept restore point needs and released
//!   before the oldest open restore point was taken goes, its row, then its
//!   blob where no other row names it (`removable_contents`);
//! - **a folder no restore point needs**, none of its restore points kept
//!   or open and no journal of it unsettled, keeps nothing: every state of
//!   its sequence goes and every content it holds is released at its
//!   latest scan, so the content rule above takes each, and its next scan
//!   is a first again. Its sequence's last whole state and the differences
//!   after it go together with the release, in one commit, never one
//!   without the other: a scan that read a state whose holders were half
//!   let go would move holders that are not there;
//! - the counts and the bytes go to `workspace.restore_point.expired`, on
//!   the system stream and withheld, as `artifact.collected` is, committed
//!   with the rows.
//!
//! Each pass removes at most its bound of blobs ([`PASS_BLOBS`]): what
//! remains is the next pass's. A blob's row goes in the pass's commit and
//! its file after it, under the writer and only while no row names it, so a
//! host killed between the two leaves a file no row names, which the orphans'
//! removal at a later start takes past the grace (`restore_point.expiring`).
//!
//! **The orphans** ([`RestoreStore::remove_orphans`]), at a host's start
//! after its expiry passes, as the artifact store's collection removes a
//! blob no record names: every temporary in `restore/tmp`; every blob row no
//! row names, a batch a killed scan placed and never named, stored more than
//! the grace before; and every blob file with no row, written more than the
//! grace before. The grace is what keeps a live scan's batches, which no row
//! names until its last commit, from being taken under it, whatever process
//! writes them; and a start runs it after recovery's own scans have committed
//! and before the host serves, so no scan of its own is live then either.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::artifact::ContentDigest;
use oath_core::event::{DomainEvent, NewEvent, RestorePointsExpired, StreamRef};
use oath_core::ids::{EventId, RestoreId, RestorePointId, SessionId, TurnId, WorkspaceId};
use oath_core::restore::{RestorePoint, RestorePointStatus, WorkspaceScan, WorkspaceScanStatus};

use super::RestoreStore;
use crate::error::{StoreError, StoreResult};
use crate::event::EventWriter;
use crate::repository::restore as rows;

/// The most blobs one expiry pass removes.
///
/// **Provisional**, number: a commit of the restore store's rows alone, which
/// no catalog walk follows, stays small at that size, and a pass run at a
/// turn's end, after its span's close, lengthens that end by at most that many
/// removals.
pub const PASS_BLOBS: usize = 10_000;

/// How long an orphan of the restore store is kept before a host's start
/// removes it: the artifact collection's grace, which covers a scan's writes
/// not yet committed.
pub const GRACE: Duration = crate::artifact::collection::GRACE;

/// What undo keeps, as the person's `[undo]` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// Each session's latest turns and restores kept, counted together.
    pub keep_turns: u32,
    /// The days a turn or a restore is kept after its first span was taken.
    pub keep_days: u32,
    /// A folder's past versions kept, in bytes of content.
    pub keep_bytes: u64,
}

/// What one expiry pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expired {
    /// Restore points marked `EXPIRED`.
    pub restore_points: u64,
    /// Scans whose state went, their rows marked `EXPIRED`.
    pub scans: u64,
    /// What the folder held of contents, its rows removed.
    pub contents: u64,
    /// Blobs whose rows went, each file unlinked after the commit.
    pub blobs: u64,
    /// Those blobs' stored bytes.
    pub bytes: u64,
    /// Whether the folder is one no restore point needs, which keeps
    /// nothing: its host's cache of it is the caller's to set aside.
    pub emptied: bool,
    /// Whether the pass stopped at its bound, leaving the rest to the next.
    pub more: bool,
    /// `workspace.restore_point.expired`, where the pass changed anything.
    pub event_id: Option<EventId>,
}

impl Expired {
    fn changed(&self) -> bool {
        self.restore_points > 0 || self.scans > 0 || self.contents > 0 || self.blobs > 0
    }
}

/// What a host's start removed of the restore store's orphans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Orphans {
    /// Temporaries in `restore/tmp`.
    pub temporaries: u64,
    /// Blob rows no row named, past the grace.
    pub rows: u64,
    /// Blob files unlinked: those rows', and those with no row past the
    /// grace.
    pub files: u64,
}

/// A turn or a restore of one session: what expires whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Of {
    Turn(TurnId),
    Restore(RestoreId),
}

/// When a turn's or a restore's first span was taken, the order they
/// expire in.
type Taken = (Timestamp, RestorePointId);

/// One turn's or restore's spans in a folder.
#[derive(Debug)]
struct Group<'a> {
    /// Its first span's taking, the order turns expire in.
    first: Taken,
    points: Vec<&'a RestorePoint>,
    /// Whether any of its spans is open, or named by an unsettled journal.
    pinned: bool,
}

/// What a pass would do, judged on one connection.
#[derive(Debug, Default)]
struct Decision {
    /// The restore points to mark `EXPIRED`, oldest first.
    points: Vec<RestorePointId>,
    /// The scans whose states go, oldest first.
    scans: Vec<WorkspaceScan>,
    /// Whether the folder is one no restore point needs.
    empty: bool,
    /// For such a folder, the rest of its sequence's kept scans, from its
    /// last whole state on, which go with the release of its contents.
    chain: Vec<WorkspaceScan>,
    /// The scan its contents are released at: its latest.
    latest_seq: Option<u64>,
}

impl Decision {
    fn anything(&self) -> bool {
        !self.points.is_empty() || !self.scans.is_empty() || (self.empty && !self.chain.is_empty())
    }
}

fn day_bound(days: u32) -> Duration {
    Duration::from_secs(u64::from(days) * 24 * 60 * 60)
}

/// Judge what retention takes of the folder `workspace_id` now.
fn decide(
    connection: &Connection,
    workspace_id: WorkspaceId,
    retention: &Retention,
    now: Timestamp,
) -> StoreResult<Decision> {
    let points = rows::points_in_folder(connection, workspace_id)?;
    let unsettled = rows::unsettled_journals(connection)?;
    // Never expired: an open span, and every point an unsettled journal
    // names. The anchors are those whose opening state is read again: an open
    // point's at its close, and a journal's own point's and its rollback's at a
    // start's settling.
    let mut pinned: BTreeSet<RestorePointId> = BTreeSet::new();
    let mut anchors: BTreeSet<RestorePointId> = BTreeSet::new();
    for point in &points {
        if point.status == RestorePointStatus::Open {
            pinned.insert(point.id);
            anchors.insert(point.id);
        }
    }
    for journal in &unsettled {
        pinned.extend(journal.point_ids.iter().copied());
        for own in [journal.own_point_id, journal.rollback_point_id]
            .into_iter()
            .flatten()
        {
            pinned.insert(own);
            anchors.insert(own);
        }
    }
    let mut groups: BTreeMap<(SessionId, Of), Group<'_>> = BTreeMap::new();
    for point in points
        .iter()
        .filter(|point| point.status != RestorePointStatus::Expired)
    {
        let of = match (point.turn_id, point.restore_id) {
            (Some(turn_id), _) => Of::Turn(turn_id),
            (None, Some(restore_id)) => Of::Restore(restore_id),
            (None, None) => continue,
        };
        let group = groups
            .entry((point.session_id, of))
            .or_insert_with(|| Group {
                first: (point.taken_at, point.id),
                points: Vec::new(),
                pinned: false,
            });
        group.first = group.first.min((point.taken_at, point.id));
        group.pinned |= pinned.contains(&point.id);
        group.points.push(point);
    }

    let mut expiring: BTreeSet<(SessionId, Of)> = BTreeSet::new();
    // Each session's latest turns and restores, counted together.
    let mut by_session: BTreeMap<SessionId, Vec<(Taken, Of)>> = BTreeMap::new();
    for ((session_id, of), group) in &groups {
        by_session
            .entry(*session_id)
            .or_default()
            .push((group.first, *of));
    }
    let keep_turns = usize::try_from(retention.keep_turns).unwrap_or(usize::MAX);
    for (session_id, mut taken) in by_session {
        taken.sort_unstable_by(|a, b| b.cmp(a));
        for (_, of) in taken.into_iter().skip(keep_turns) {
            expiring.insert((session_id, of));
        }
    }
    // Taken within the days kept, judged by the first span.
    let days = day_bound(retention.keep_days);
    for (key, group) in &groups {
        if now.saturating_duration_since(group.first.0) > days {
            expiring.insert(*key);
        }
    }
    expiring.retain(|key| !groups[key].pinned);

    // The folder's past versions within their bound, the oldest kept turn
    // or restore expiring first past it.
    let mut needs: BTreeMap<(SessionId, Of), Vec<ContentDigest>> = BTreeMap::new();
    let mut needed: BTreeMap<ContentDigest, u64> = BTreeMap::new();
    for (key, group) in &groups {
        let mut digests = BTreeSet::new();
        // An open point's needs are written at its close: it has none yet.
        for point in &group.points {
            digests.extend(rows::point_contents(connection, point.id)?);
        }
        if !expiring.contains(key) {
            for digest in &digests {
                *needed.entry(digest.clone()).or_default() += 1;
            }
        }
        needs.insert(*key, digests.into_iter().collect());
    }
    // Whether a path of the folder's latest state holds each content its
    // kept points need, asked of that content alone, rather than reading
    // every content the folder holds.
    let mut held: BTreeSet<ContentDigest> = BTreeSet::new();
    let mut sizes: BTreeMap<ContentDigest, u64> = BTreeMap::new();
    let mut past = 0u64;
    for digest in needed.keys() {
        let size = rows::blob(connection, digest)?.map_or(0, |blob| blob.size);
        sizes.insert(digest.clone(), size);
        if rows::content(connection, workspace_id, digest)?.is_some_and(|c| c.holders > 0) {
            held.insert(digest.clone());
        } else {
            past = past.saturating_add(size);
        }
    }
    if past > retention.keep_bytes {
        let mut oldest: Vec<(Taken, (SessionId, Of))> = groups
            .iter()
            .filter(|(key, group)| !group.pinned && !expiring.contains(key))
            .map(|(key, group)| (group.first, *key))
            .collect();
        oldest.sort_unstable();
        for (_, key) in oldest {
            if past <= retention.keep_bytes {
                break;
            }
            expiring.insert(key);
            for digest in &needs[&key] {
                let Some(count) = needed.get_mut(digest) else {
                    continue;
                };
                *count -= 1;
                if *count == 0 && !held.contains(digest) {
                    past = past.saturating_sub(sizes.get(digest).copied().unwrap_or(0));
                }
            }
        }
    }

    let mut decision = Decision::default();
    // A turn or a restore expiring holds no open point: one would pin it.
    let mut going: Vec<&RestorePoint> = expiring
        .iter()
        .flat_map(|key| groups[key].points.iter().copied())
        .collect();
    going.sort_unstable_by_key(|point| (point.taken_at, point.id));
    decision.points = going.iter().map(|point| point.id).collect();
    // A folder with an unsettled journal always keeps the restore points
    // it names, pinned above, so it is never one no restore point needs.
    decision.empty = groups.keys().all(|key| expiring.contains(key));

    // Where what is kept of the sequence starts: the whole state at or
    // before the oldest anchor's opening scan, or, where there is none,
    // the latest whole state.
    let mut anchor_seqs = Vec::new();
    for point in points.iter().filter(|point| anchors.contains(&point.id)) {
        if let Some(scan) = rows::scan(connection, point.opened_scan_id)? {
            anchor_seqs.push(scan.seq);
        }
    }
    let base = match anchor_seqs.iter().min() {
        Some(oldest) => rows::whole_at_or_before(connection, workspace_id, *oldest)?,
        None => match rows::latest_stored_scan(connection, workspace_id)? {
            Some(latest) => rows::whole_at_or_before(connection, workspace_id, latest.seq)?,
            None => None,
        },
    };
    let scans: Vec<WorkspaceScan> = rows::scans_for_folder(connection, workspace_id, 1)?
        .into_iter()
        .filter(|scan| scan.status == WorkspaceScanStatus::Kept)
        .collect();
    decision.latest_seq = rows::latest_scan(connection, workspace_id)?.map(|scan| scan.seq);
    match &base {
        Some(base) => {
            for scan in scans {
                if scan.seq < base.seq {
                    decision.scans.push(scan);
                } else if decision.empty {
                    decision.chain.push(scan);
                }
            }
        }
        // No whole state is kept: nothing before one to prune, and a folder
        // no restore point needs lets every scan go with its contents.
        None if decision.empty => decision.chain = scans,
        None => {}
    }
    Ok(decision)
}

/// A pass's removals so far, within its bound.
struct Pass {
    budget: usize,
    expired: Expired,
    unlink: Vec<ContentDigest>,
}

impl Pass {
    fn full(&self) -> bool {
        self.unlink.len() >= self.budget
    }

    /// Remove `digest`'s blob row where no row names it now: its file is
    /// unlinked after the commit.
    fn blob(&mut self, tx: &Transaction<'_>, digest: &ContentDigest) -> StoreResult<()> {
        let stored = rows::blob(tx, digest)?.map_or(0, |blob| blob.stored_size);
        if rows::remove_blob_row(tx, digest)? {
            self.expired.blobs += 1;
            self.expired.bytes = self.expired.bytes.saturating_add(stored);
            self.unlink.push(digest.clone());
        }
        Ok(())
    }

    /// Mark `scan` `EXPIRED`, its state gone.
    fn scan(&mut self, tx: &Transaction<'_>, scan: &WorkspaceScan) -> StoreResult<()> {
        tx.execute(
            "UPDATE workspace_scans SET status = 'EXPIRED', state_digest = NULL WHERE id = ?1",
            [scan.id.to_string()],
        )?;
        self.expired.scans += 1;
        if let Some(digest) = &scan.state_digest {
            self.blob(tx, digest)?;
        }
        Ok(())
    }
}

/// Apply `decision` inside the pass's transaction, judged again on it.
fn apply(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    decision: &Decision,
    pass: &mut Pass,
) -> StoreResult<()> {
    for point_id in &decision.points {
        if pass.full() {
            pass.expired.more = true;
            return Ok(());
        }
        let Some(point) = rows::point(tx, *point_id)? else {
            continue;
        };
        tx.execute(
            "UPDATE restore_points SET status = 'EXPIRED', changes_digest = NULL WHERE id = ?1",
            [point_id.to_string()],
        )?;
        tx.execute(
            "DELETE FROM restore_point_contents WHERE restore_point_id = ?1",
            [point_id.to_string()],
        )?;
        pass.expired.restore_points += 1;
        if let Some(digest) = &point.changes_digest {
            pass.blob(tx, digest)?;
        }
    }
    for scan in &decision.scans {
        if pass.full() {
            pass.expired.more = true;
            return Ok(());
        }
        pass.scan(tx, scan)?;
    }
    if decision.empty {
        // The sequence's last whole state and what follows it go with the
        // release of everything the folder holds, in this one commit, or
        // not at all in this pass.
        let stored = decision
            .chain
            .iter()
            .filter(|scan| scan.state_digest.is_some())
            .count();
        if pass.unlink.len() + stored > pass.budget {
            pass.expired.more = true;
            return Ok(());
        }
        for scan in &decision.chain {
            pass.scan(tx, scan)?;
        }
        if let Some(latest) = decision.latest_seq {
            tx.execute(
                "UPDATE restore_contents SET holders = 0, released_seq = ?2
                 WHERE workspace_id = ?1 AND holders > 0",
                params![
                    workspace_id.to_string(),
                    i64::try_from(latest).unwrap_or(i64::MAX)
                ],
            )?;
        }
        pass.expired.emptied = true;
    }
    let room = pass.budget.saturating_sub(pass.unlink.len());
    let removable = rows::removable_contents(tx, workspace_id, room + 1)?;
    for digest in &removable {
        if pass.full() {
            pass.expired.more = true;
            break;
        }
        if rows::remove_content_row(tx, workspace_id, digest)? {
            pass.expired.contents += 1;
            pass.blob(tx, digest)?;
        }
    }
    Ok(())
}

impl RestoreStore {
    /// One expiry pass over the folder `workspace_id` at `now`, as the
    /// module says, removing at most `budget` blobs. The caller holds the
    /// folder's locks, so no scan of it is half recorded meanwhile.
    /// `caused_by` gives what `workspace.restore_point.expired` is caused
    /// by, asked only when the pass will change something: a span's
    /// `workspace.restore_point.closed`, or a start's `recovery.started`.
    ///
    /// # Errors
    ///
    /// Returns the store's error when it cannot read or commit, and then
    /// nothing is removed; and [`StoreError::Io`] when a blob's file cannot
    /// be unlinked after the commit, which leaves it to the orphans'
    /// removal at a later start.
    pub fn expire(
        &self,
        writer: &EventWriter,
        workspace_id: WorkspaceId,
        retention: &Retention,
        now: Timestamp,
        budget: usize,
        caused_by: &dyn Fn() -> StoreResult<Option<EventId>>,
    ) -> StoreResult<Expired> {
        // What would go, read first, so the cause is committed before the
        // change it causes, and only when there is one.
        let worth = {
            let reader = self.db.reader()?;
            decide(&reader, workspace_id, retention, now)?.anything()
                || !rows::removable_contents(&reader, workspace_id, 1)?.is_empty()
        };
        if !worth {
            return Ok(Expired::default());
        }
        let cause = caused_by()?;
        let (pass, envelopes) = writer.commit_within(|tx| {
            // Judged again inside the write, so what goes is what retention
            // takes at the commit.
            let decision = decide(tx, workspace_id, retention, now)?;
            let mut pass = Pass {
                budget,
                expired: Expired::default(),
                unlink: Vec::new(),
            };
            apply(tx, workspace_id, &decision, &mut pass)?;
            let mut events = Vec::new();
            if pass.expired.changed() {
                let mut event = NewEvent::builder(
                    StreamRef::system(),
                    now,
                    DomainEvent::RestorePointsExpired(RestorePointsExpired {
                        restore_points: pass.expired.restore_points,
                        scans: pass.expired.scans,
                        blobs: pass.expired.blobs,
                        bytes: pass.expired.bytes,
                    }),
                );
                if let Some(cause) = cause {
                    event = event.caused_by(cause);
                }
                events.push(event.build());
            }
            Ok((pass, events))
        })?;
        let Pass {
            mut expired,
            unlink,
            ..
        } = pass;
        expired.event_id = envelopes.first().map(|envelope| envelope.id);
        if !unlink.is_empty() {
            // The rows are gone and their files not yet unlinked: a host
            // killed here leaves blobs no row names, which a start past the
            // grace removes.
            oath_core::failpoint!("restore_point.expiring");
            self.unlink_unnamed(&unlink)?;
        }
        Ok(expired)
    }

    /// Remove the restore store's orphans at a host's start, at `now`, as
    /// the module says: every temporary, and every blob no row names past
    /// the grace, its row first where it has one and its file after,
    /// under the writer. Run after the start's expiry passes, once every
    /// scan of the start's own has committed and before the host serves.
    ///
    /// # Errors
    ///
    /// Returns the store's error when it cannot read or commit, and
    /// [`StoreError::Io`] when a directory cannot be read or a file
    /// removed.
    pub fn remove_orphans(&self, now: Timestamp) -> StoreResult<Orphans> {
        let mut orphans = Orphans::default();
        let temporaries = self.root.join(super::TEMPORARIES);
        match std::fs::read_dir(&temporaries) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.map_err(|e| StoreError::io(temporaries.display(), e))?;
                    let path = entry.path();
                    if entry.file_type().is_ok_and(|kind| !kind.is_dir()) {
                        match std::fs::remove_file(&path) {
                            Ok(()) => orphans.temporaries += 1,
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(error) => return Err(StoreError::io(path.display(), error)),
                        }
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::io(temporaries.display(), error)),
        }
        let before = crate::artifact::collection::grace_ends(now);
        // A blob row no row names, past the grace: a batch a killed scan
        // placed and never named. Within the grace it may be a live scan's,
        // named at its last commit, and is kept.
        let unnamed = {
            let mut connection = self.db.writer();
            let tx =
                connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut gone = Vec::new();
            for (digest, stored_at) in rows::unnamed_blobs(&tx)? {
                if stored_at < before && rows::remove_blob_row(&tx, &digest)? {
                    gone.push(digest);
                }
            }
            tx.commit()?;
            gone
        };
        orphans.rows = unnamed.len() as u64;
        orphans.files += self.unlink_unnamed(&unnamed)? as u64;
        // A blob file with no row, written past the grace: what a kill
        // after a batch's renames and before its commit, or after a pass's
        // commit and before its unlinks, leaves.
        let mut aged = Vec::new();
        for (digest, path) in self.blob_files()? {
            let written = std::fs::symlink_metadata(&path)
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|since| {
                    Timestamp::from_unix_nanos(since.as_nanos().try_into().ok()?).ok()
                });
            if written.is_some_and(|written| written < before) {
                aged.push(digest);
            }
        }
        // Unlinked under the writer, only where no row names the digest by
        // then: a scan that stored the content again keeps its file.
        orphans.files += self.unlink_unnamed(&aged)? as u64;
        Ok(orphans)
    }

    /// Every blob file the store's shards hold, by its digest, whatever
    /// its row: a name that is no digest is no blob of the store's.
    fn blob_files(&self) -> StoreResult<Vec<(ContentDigest, std::path::PathBuf)>> {
        let mut out = Vec::new();
        let shards = match std::fs::read_dir(&self.root) {
            Ok(shards) => shards,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(error) => return Err(StoreError::io(self.root.display(), error)),
        };
        for shard in shards {
            let shard = shard.map_err(|e| StoreError::io(self.root.display(), e))?;
            let name = shard.file_name().to_string_lossy().into_owned();
            if name.len() != 2 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            if !shard.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let dir = shard.path();
            for blob in std::fs::read_dir(&dir).map_err(|e| StoreError::io(dir.display(), e))? {
                let blob = blob.map_err(|e| StoreError::io(dir.display(), e))?;
                let hex = blob.file_name().to_string_lossy().into_owned();
                if !blob.file_type().is_ok_and(|kind| kind.is_file()) {
                    continue;
                }
                if let Ok(digest) = format!("blake3:{hex}").parse::<ContentDigest>()
                    && super::blob_path(&self.root, &digest) == blob.path()
                {
                    out.push((digest, blob.path()));
                }
            }
        }
        Ok(out)
    }
}

/// Every folder the restore store holds anything of: what a host's start
/// makes an expiry pass over.
///
/// # Errors
///
/// As [`rows::restore_folders`].
pub fn folders(connection: &Connection) -> StoreResult<Vec<WorkspaceId>> {
    rows::restore_folders(connection)
}

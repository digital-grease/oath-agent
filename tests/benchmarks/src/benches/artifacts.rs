//! Local artifact put and range read.
//!
//! Content-addressed puts of distinct blobs the size of a large tool output,
//! and reads of a range from the middle of one, as an observation's
//! pointer is followed.

use std::path::Path;
use std::sync::Arc;

use oath_core::artifact::ArtifactKind;
use oath_core::eval::BenchmarkSize;
use oath_core::time::{Clock, SystemClock};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};
use oath_store::{Database, DatabaseConfig};

use super::{Measured, sized};
use crate::measure::{Dimension, time};
use crate::{BenchError, BenchResult};

/// The fixture: 256 KiB of text-like bytes per blob, distinct per put.
const FIXTURE: u32 = 1;

const BLOB_BYTES: usize = 256 * 1024;
const RANGE_BYTES: u64 = 4 * 1024;

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let (puts, reads): (u32, u32) = sized(size, (20, 50), (500, 2_000));
    let fail =
        |what: &'static str| move |e: oath_store::StoreError| BenchError::from_cause(what, e);
    let db = Arc::new(
        Database::open(DatabaseConfig::new(dir.join("state.db"))).map_err(fail("a store"))?,
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = LocalCasArtifactStore::open(dir.join("artifacts"), db, clock)
        .map_err(fail("an artifact store"))?;
    // Lines of a log, each numbered, so every blob differs and compresses
    // as real output does.
    let blob = |n: u32| -> Vec<u8> {
        let mut out = Vec::with_capacity(BLOB_BYTES);
        let mut line = 0u64;
        while out.len() < BLOB_BYTES {
            out.extend_from_slice(
                format!(
                    "blob {n} line {line}: compiling crate with {} warnings\n",
                    line % 7
                )
                .as_bytes(),
            );
            line += 1;
        }
        out.truncate(BLOB_BYTES);
        out
    };
    let blobs: Vec<Vec<u8>> = (0..puts).map(blob).collect();
    let mut ids = Vec::with_capacity(blobs.len());
    let mut failure = None;
    let mut next = blobs.iter();
    let put = time(puts, || {
        let bytes = next.next().expect("a blob per put");
        match store.put(
            bytes,
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        ) {
            Ok(artifact) => ids.push(artifact.id),
            Err(e) => failure = Some(e),
        }
    });
    if let Some(e) = failure {
        return Err(BenchError::from_cause("a put", e));
    }
    let middle = (BLOB_BYTES as u64 - RANGE_BYTES) / 2;
    let mut which = 0usize;
    let mut failure = None;
    let read = time(reads, || {
        let id = ids[which % ids.len()];
        which += 1;
        if let Err(e) = store.range(id, middle, RANGE_BYTES) {
            failure = Some(e);
        }
    });
    if let Some(e) = failure {
        return Err(BenchError::from_cause("a range read", e));
    }
    Ok(Measured::of(
        FIXTURE,
        vec![
            Dimension::of_durations("put 256 KiB", &put),
            Dimension::of_durations("range read 4 KiB", &read),
        ],
    ))
}

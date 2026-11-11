//! The restore-point benchmark's count (tenth), at its smoke size, built with the
//! crate's `fault-injection` feature:
//!
//! ```text
//! cargo nextest run -p oath-benchmarks --features fault-injection --test restore_point
//! ```
//!
//! The files a span's two scans read are counted where counts them, at the failpoint
//! `restore_point.file_read`, and each ignored directory's measure at
//! `isolation.listed`'s subject `restore-measure`; the count each scan gives itself,
//! which a timed run reports, is held to them.

#![cfg(feature = "fault-injection")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oath_benchmarks::BenchmarkSize;
use oath_benchmarks::benches::restore::Lab;

/// After a folder's first scan, which reads every kept file and measures its
/// large ignored directory, each span's opening scan reads nothing and its
/// closing scan exactly the files rewritten in it, counted at
/// `restore_point.file_read`, and no scan measures the ignored directory again
/// while it stands.
#[test]
fn a_spans_scans_read_exactly_what_changed_counted_at_the_failpoint() {
    let dir = tempfile::tempdir().unwrap();
    let reads = Arc::new(AtomicU64::new(0));
    let measures = Arc::new(AtomicU64::new(0));
    let folder = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("folder")
        .display()
        .to_string();
    let _reads = {
        let reads = Arc::clone(&reads);
        let within = format!("restore-scan {folder}/");
        oath_core::failpoint::call_at("restore_point.file_read", move |at| {
            if at.starts_with(&within) {
                reads.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let _measures = {
        let measures = Arc::clone(&measures);
        let within = format!("restore-measure {folder}/");
        oath_core::failpoint::call_at("isolation.listed", move |at| {
            if at.starts_with(&within) {
                measures.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let mut lab = Lab::new(dir.path(), BenchmarkSize::Smoke).unwrap();
    let (_, first_read) = lab.first_scan().unwrap();
    assert_eq!(reads.swap(0, Ordering::SeqCst), first_read);
    assert_eq!(
        first_read,
        lab.kept.len() as u64 + 1,
        "every kept file and `.gitignore`"
    );
    assert!(
        measures.swap(0, Ordering::SeqCst) > 0,
        "the first scan measured the ignored directory"
    );
    for round in 0..3 {
        let span = lab.span(round).unwrap();
        assert_eq!(span.opening_read, 0);
        assert_eq!(span.closing_read, 20, "the smoke size's twenty rewritten");
        assert_eq!(
            reads.swap(0, Ordering::SeqCst),
            span.opening_read + span.closing_read,
            "counted at the failpoint as each scan counts itself"
        );
        assert_eq!(
            measures.swap(0, Ordering::SeqCst),
            0,
            "not measured again while it stands"
        );
    }
}

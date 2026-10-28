//! A benchmark result, kept as JSON and indexed in an evaluation store.
//!
//! ```text
//! <dir>/eval.db
//! <dir>/benchmarks/<benchmark-result id>.json
//! ```
//!
//! A result's identity is the digest of its body, so the same body is the
//! same result, and a file that does not match its name is refused on read.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use oath_core::eval::{
    Benchmark, BenchmarkAcceptanceEntry, BenchmarkDimensionEntry, BenchmarkResultEntry,
    BenchmarkSize,
};
use oath_core::time::Timestamp;
use oath_store::artifact::content_digest;
use oath_store::eval::EvalStore;

use crate::environment::Environment;
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The result format this build writes.
pub const RESULT_FORMAT_VERSION: u32 = 1;

/// The prefix every result identity carries.
pub const RESULT_PREFIX: &str = "benchmark-result_";

/// One run of one benchmark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkResult {
    /// `benchmark-result_<digest of the body without this field>`.
    pub id: String,
    /// [`RESULT_FORMAT_VERSION`].
    pub format_version: u32,
    /// Which benchmark.
    pub benchmark: Benchmark,
    /// At what size.
    pub size: BenchmarkSize,
    /// What it ran on.
    pub environment: Environment,
    /// What it measured, each by name.
    pub dimensions: Vec<Dimension>,
    /// When it ran.
    pub recorded_at: Timestamp,
}

impl BenchmarkResult {
    /// A result, sealed by its digest.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] if the body cannot be encoded.
    pub fn seal(
        benchmark: Benchmark,
        size: BenchmarkSize,
        environment: Environment,
        dimensions: Vec<Dimension>,
        recorded_at: Timestamp,
    ) -> BenchResult<Self> {
        let mut result = Self {
            id: String::new(),
            format_version: RESULT_FORMAT_VERSION,
            benchmark,
            size,
            environment,
            dimensions,
            recorded_at,
        };
        result.id = result.expected_id()?;
        Ok(result)
    }

    fn expected_id(&self) -> BenchResult<String> {
        let mut body = self.clone();
        body.id = String::new();
        let bytes = serde_json::to_vec(&body).map_err(|e| BenchError::from_cause("a result", e))?;
        Ok(format!("{RESULT_PREFIX}{}", content_digest(&bytes)))
    }

    /// The digest of the environment it is compared within.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] if the environment cannot be encoded.
    pub fn environment_digest(&self) -> BenchResult<String> {
        let bytes = serde_json::to_vec(&self.environment.comparable())
            .map_err(|e| BenchError::from_cause("an environment", e))?;
        Ok(content_digest(&bytes).to_string())
    }

    /// One dimension, by name.
    #[must_use]
    pub fn dimension(&self, name: &str) -> Option<&Dimension> {
        self.dimensions.iter().find(|d| d.name == name)
    }
}

/// Where results are kept: a directory holding an evaluation store and the
/// results' files.
#[derive(Debug)]
pub struct ResultStore {
    dir: PathBuf,
    index: EvalStore,
}

impl ResultStore {
    /// Open (creating if absent) the results kept in `dir`.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] if the directory or its store cannot be opened.
    pub fn open(dir: &Path) -> BenchResult<Self> {
        let files = dir.join("benchmarks");
        std::fs::create_dir_all(&files)
            .map_err(|e| BenchError::from_cause(&files.display().to_string(), e))?;
        let index =
            EvalStore::open(dir).map_err(|e| BenchError::from_cause("the evaluation store", e))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            index,
        })
    }

    /// The evaluation store.
    #[must_use]
    pub const fn index(&self) -> &EvalStore {
        &self.index
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir
            .join("benchmarks")
            .join(format!("{}.json", id.replace(':', "-")))
    }

    /// Keep `result` and index it.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] if it cannot be written or indexed.
    pub fn save(&self, result: &BenchmarkResult) -> BenchResult<()> {
        let path = self.path(&result.id);
        let bytes =
            serde_json::to_vec_pretty(result).map_err(|e| BenchError::from_cause("a result", e))?;
        std::fs::write(&path, bytes)
            .map_err(|e| BenchError::from_cause(&path.display().to_string(), e))?;
        let entry = BenchmarkResultEntry {
            result_id: result.id.clone(),
            benchmark: result.benchmark,
            size: result.size,
            commit_id: result.environment.commit.clone(),
            build_profile: result.environment.build_profile,
            durability: result.environment.durability,
            fixture_version: result.environment.fixture_version,
            environment_digest: result.environment_digest()?,
            recorded_at: result.recorded_at,
        };
        let dimensions: Vec<BenchmarkDimensionEntry> = result
            .dimensions
            .iter()
            .map(|d| BenchmarkDimensionEntry {
                result_id: result.id.clone(),
                dimension: d.name.clone(),
                unit: d.unit,
                samples: d.samples,
                p50: d.p50,
                p95: d.p95,
                p99: d.p99,
            })
            .collect();
        self.index
            .record_benchmark(&entry, &dimensions)
            .map_err(|e| BenchError::from_cause("indexing a result", e))
    }

    /// A kept result, checked against its identity.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] for a result not kept here, or one whose file
    /// does not match its identity.
    pub fn load(&self, id: &str) -> BenchResult<BenchmarkResult> {
        let path = self.path(id);
        let bytes =
            std::fs::read(&path).map_err(|e| BenchError::from_cause(&format!("result {id}"), e))?;
        let result: BenchmarkResult = serde_json::from_slice(&bytes)
            .map_err(|e| BenchError::from_cause(&format!("result {id}"), e))?;
        if result.id != id || result.expected_id()? != id {
            return Err(BenchError(format!(
                "result {id} does not match its identity"
            )));
        }
        Ok(result)
    }

    /// The latest result of `result`'s benchmark and size, in its
    /// environment, recorded before it: the baseline it is compared with.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] if the store cannot be read.
    pub fn baseline_for(&self, result: &BenchmarkResult) -> BenchResult<Option<BenchmarkResult>> {
        let digest = result.environment_digest()?;
        let earlier = self
            .index
            .benchmarks(
                Some(result.benchmark),
                Some(result.size),
                Some(&digest),
                None,
            )
            .map_err(|e| BenchError::from_cause("reading results", e))?;
        earlier
            .into_iter()
            .find(|e| e.result_id != result.id)
            .map(|e| self.load(&e.result_id))
            .transpose()
    }

    /// The acceptances of `result`'s regressions.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] if the store cannot be read.
    pub fn acceptances(&self, result: &str) -> BenchResult<Vec<BenchmarkAcceptanceEntry>> {
        self.index
            .acceptances(result)
            .map_err(|e| BenchError::from_cause("reading acceptances", e))
    }
}

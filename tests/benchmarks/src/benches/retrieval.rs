//! Full-text and vector retrieval as the memory corpus grows.
//!
//! The person's project facts, remembered as `oath memory remember` states
//! them, then recalled proactively by a turn's words, end to end: the
//! eligible set, the full-text and vector channels, fusion, scoring and the
//! recall's own record. Once with full text alone, once with a vector
//! channel whose embedder is a deterministic bag of words, so what is
//! measured is the host's work and never a model's.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use oath_core::eval::BenchmarkSize;
use oath_core::event::RecallPath;
use oath_core::memory::{EmbeddingSource, MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_inference::embedding::{EmbedError, EmbedPurpose, Embedder, EmbedderIdentity};
use oath_runtime::memory::MemoryHost;
use oath_runtime::recall::RecallRequest;

use super::world::World;
use super::{Measured, runtime, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture: one fact per service, a port each, sixty-four dimensions.
const FIXTURE: u32 = 1;

const DIMENSIONS: usize = 64;

/// Words to vectors, by hashing each to a bucket.
#[derive(Debug)]
struct Words {
    identity: EmbedderIdentity,
}

impl Embedder for Words {
    fn identity(&self) -> &EmbedderIdentity {
        &self.identity
    }

    fn embed(&self, texts: &[String], _purpose: EmbedPurpose) -> Result<Vec<Vec<f32>>, EmbedError> {
        Ok(texts
            .iter()
            .map(|text| {
                let mut v = [0.0_f32; DIMENSIONS];
                for word in text.split_whitespace().filter(|w| w.len() > 3) {
                    let bucket = word
                        .bytes()
                        .fold(7_usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize))
                        % DIMENSIONS;
                    v[bucket] += 1.0;
                }
                let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
                v.iter().map(|x| x / norm).collect()
            })
            .collect())
    }
}

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let corpora: &[usize] = sized(size, &[100], &[1_000, 5_000]);
    let queries: u32 = sized(size, 10, 50);
    let rt = runtime()?;
    let mut dimensions = Vec::new();
    for &corpus in corpora {
        for vector in [false, true] {
            let world = World::new(
                &super::directory(&dir.join(format!("{corpus}-{vector}")))?,
                &rt,
            )?;
            dimensions.push(recall(&world, corpus, vector, queries)?);
        }
    }
    Ok(Measured::of(FIXTURE, dimensions))
}

fn recall(world: &World, corpus: usize, vector: bool, queries: u32) -> BenchResult<Dimension> {
    let fail =
        |what: &'static str| move |e: oath_runtime::RuntimeError| BenchError::from_cause(what, e);
    let mut host = MemoryHost::new(
        Arc::clone(&world.db),
        Arc::clone(&world.writer),
        Arc::clone(&world.artifacts),
        Arc::clone(&world.clock),
    );
    if vector {
        host = host.with_embedder(Arc::new(Words {
            identity: EmbedderIdentity {
                source: EmbeddingSource::Endpoint,
                model: "bench-words".to_owned(),
                deployment: "http://127.0.0.1:1/v1/embeddings".to_owned(),
                dimensions: DIMENSIONS as u32,
            },
        }));
    }
    let origin = host
        .person_in_session(LOCAL_USER, world.context.session_id)
        .map_err(fail("the person's origin"))?;
    for n in 0..corpus {
        host.remember(
            &origin,
            &format!(
                "the service named {} listens on port {} behind the {} proxy",
                service(n),
                8_000 + n,
                ["edge", "inner", "admin"][n % 3]
            ),
            MemoryType::Fact,
            ScopeAnswer::Project,
        )
        .map_err(fail("remembering"))?;
    }
    let estimate = |text: &str| text.len() as u64 / 4;
    let mut samples = Vec::with_capacity(queries as usize);
    for q in 0..queries {
        let query = format!(
            "which port does the service named {} listen on",
            service((q as usize * 7) % corpus)
        );
        let started = Instant::now();
        host.recall(
            &origin,
            &RecallRequest {
                path: RecallPath::Proactive,
                query: &query,
                query_entities: &[],
                limit: 8,
                token_budget: Some(2_000),
                include_history: false,
                at: None,
            },
            &estimate,
            None,
        )
        .map_err(fail("recalling"))?;
        samples.push(started.elapsed());
    }
    Ok(Dimension::of_durations(
        &format!(
            "{} recall over {corpus}",
            if vector {
                "full-text and vector"
            } else {
                "full-text"
            }
        ),
        &samples,
    ))
}

/// A service's name, unlike its neighbours'.
fn service(n: usize) -> String {
    let syllables = ["ka", "lo", "mi", "ne", "su", "ta", "vo", "ri"];
    let mut name = String::new();
    let mut k = n + 1;
    while k > 0 {
        name.push_str(syllables[k % syllables.len()]);
        k /= syllables.len();
    }
    name
}

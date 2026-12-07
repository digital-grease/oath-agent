//! The evaluation store, `eval.db`.
//!
//! # Another database, not another part of this one
//!
//! Evaluation records are not operational history: no event records them and no
//! host reads them to decide what to do. They are kept in a SQLite file of
//! their own, beside `state.db`, with migrations of their own
//! ([`crate::migration::EVAL_MIGRATIONS`]). So unlike the operational
//! repositories, whose writes take a transaction the event writer owns, this
//! store writes for itself: there is no ledger here for a write to commit with.
//!
//! # An index of metadata forms
//!
//! A case, a run record and a comparison are files kept beside this database
//! and named by identity. The rows here index them, each the metadata form of
//! its record ([`oath_core::eval`]), so a search answers nothing a reader at
//! `METADATA` could not already read.
//!
//! # Held-out rows
//!
//! Every query that can return a held-out row takes the held-out cases the
//! caller's run-scoped authority covers, and returns a held-out row only for
//! one of those. Without authority a held-out row is indistinguishable from
//! one that does not exist. [`EvalStore::audit`] appends a decision to an audit
//! no statement can change or remove.
//!
//! # Experiments
//!
//! An experiment's manifest is a file named by its digest; the store indexes
//! it, each of its trials, and what each phase concluded, every row written
//! once. A held-out trial is a held-out row. A phase's conclusion is counts and
//! verdicts naming no case, so whether a frozen candidate passed its held-out
//! set is readable without the authority to read it.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension as _, params, params_from_iter};

use oath_core::eval::{
    BenchmarkAcceptanceEntry, BenchmarkDimensionEntry, BenchmarkResultEntry, EvalCaseEntry,
    EvalRunEntry, EvaluationSpendEntry, ExperimentEntry, ExperimentPhaseEntry,
    ExperimentTrialEntry, HeldOutAuditEntry, PromotionEntry, ProposalDecisionEntry, ProposalEntry,
    RoutingRegretEntry, RoutingRegretRunEntry, RubricScore, RunComparisonEntry, Verdict,
};

use oath_core::mining::{
    CaseDraftEntry, DraftDecisionEntry, MiningFindingEntry, MiningQuery, MiningRunEntry,
};

use crate::db::{Database, DatabaseConfig};
use crate::error::{StoreError, StoreResult};
use crate::repository::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_text, timestamp_from_sql, u64_from_sql, u64_to_sql,
};

/// The evaluation store's file name within its directory.
pub const EVAL_DATABASE_FILE: &str = "eval.db";

/// A held-out case a caller's authority covers: its id and version.
pub type CoveredCase = (String, u32);

/// What a run search asks for. Every field narrows; none widens.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunQuery {
    /// Runs of this case only.
    pub case_id: Option<String>,
    /// Runs under this variant only.
    pub variant: Option<String>,
    /// Runs with this verdict only.
    pub verdict: Option<oath_core::eval::Verdict>,
    /// At most this many, newest first. `None` is the store's bound.
    pub limit: Option<u32>,
}

/// What an experiment search asks for: each filter left `None` asks
/// nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExperimentSearch {
    /// Of this surface.
    pub surface: Option<oath_core::eval::VariantSurface>,
    /// Recorded at or after this.
    pub since: Option<oath_core::time::Timestamp>,
    /// That tried a proposal, or did not.
    pub proposed: Option<bool>,
    /// That a person promoted, or did not.
    pub promoted: Option<bool>,
    /// Whose sealed held-out set has run, or has not.
    pub held_out_run: Option<bool>,
    /// In which some phase regressed a case, or none did.
    pub regressed: Option<bool>,
    /// At most this many. `None` is the store's bound.
    pub limit: Option<u32>,
}

/// The most rows one search returns. **Provisional**: a page large enough
/// for a person to read and small enough that a search over a long history
/// never builds an unbounded answer.
pub const MAX_ROWS: u32 = 500;

/// Whether recording a case added it or found it already there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// Added.
    New,
    /// The same record was already there.
    Already,
}

/// A draft made from a session's findings, as forgetting the session reads
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftDrawing {
    /// The draft.
    pub draft_id: String,
    /// Its findings that are the session's, which it loses.
    pub lost: Vec<String>,
    /// Its findings that are other sessions', which it keeps.
    pub kept: Vec<String>,
    /// The person's decision on it, if they made one.
    pub decision: Option<oath_core::mining::DraftDecision>,
}

/// The evaluation store.
#[derive(Debug)]
pub struct EvalStore {
    db: Database,
}

impl EvalStore {
    /// Open (creating and migrating if absent) the evaluation store in
    /// `directory`.
    ///
    /// # Errors
    ///
    /// As [`Database::open`]; a file that is another schema's is refused by
    /// its migrations.
    pub fn open(directory: &Path) -> StoreResult<Self> {
        Ok(Self {
            db: Database::open(DatabaseConfig::evaluation(
                directory.join(EVAL_DATABASE_FILE),
            ))?,
        })
    }

    /// The database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.db.path()
    }

    /// A read-only connection.
    ///
    /// # Errors
    ///
    /// As [`Database::reader`].
    fn reader(&self) -> StoreResult<Connection> {
        self.db.reader()
    }

    /// Record a case. The same `(case_id, version)` with the same digest is
    /// the same case and is recorded once; with another digest it is another
    /// case under a name already taken, and is refused.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a different case under the
    /// same id and version.
    pub fn record_case(&self, case: &EvalCaseEntry) -> StoreResult<Recorded> {
        let key = format!("{}@{}", case.case_id, case.version);
        let writer = self.db.writer();
        let existing: Option<String> = writer
            .query_row(
                "SELECT content_digest FROM eval_cases WHERE case_id = ?1 AND version = ?2",
                params![case.case_id, case.version],
                |row| row.get(0),
            )
            .optional()?;
        match existing {
            Some(digest) if digest == case.content_digest => return Ok(Recorded::Already),
            Some(_) => {
                return Err(StoreError::AlreadyExists {
                    entity: "eval case",
                    id: key,
                });
            }
            None => {}
        }
        writer
            .execute(
                "INSERT INTO eval_cases
                     (case_id, version, case_set, category, origin, content_digest, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    case.case_id,
                    case.version,
                    enum_to_sql(&case.set)?,
                    case.category,
                    enum_to_sql(&case.origin)?,
                    case.content_digest,
                    case.recorded_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("eval case", key, e))?;
        Ok(Recorded::New)
    }

    /// One case's entry, if it is a search case or one `covered` names.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn case(
        &self,
        case_id: &str,
        version: u32,
        covered: &BTreeSet<CoveredCase>,
    ) -> StoreResult<Option<EvalCaseEntry>> {
        let entry = self
            .reader()?
            .query_row(
                "SELECT case_id, version, case_set, category, origin, content_digest, recorded_at
                 FROM eval_cases WHERE case_id = ?1 AND version = ?2",
                params![case_id, version],
                |row| Ok(case_from_row(row)),
            )
            .optional()?
            .transpose()?;
        Ok(entry.filter(|entry| visible(entry.set, &entry.case_id, entry.version, covered)))
    }

    /// Every case a caller may see, by id and version: the search cases and
    /// the held-out cases `covered` names.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn cases(&self, covered: &BTreeSet<CoveredCase>) -> StoreResult<Vec<EvalCaseEntry>> {
        let (clause, values) = held_out_clause("case_set", "case_id", "version", covered);
        let connection = self.reader()?;
        let mut statement = connection.prepare(&format!(
            "SELECT case_id, version, case_set, category, origin, content_digest, recorded_at
             FROM eval_cases WHERE {clause} ORDER BY case_id, version LIMIT {MAX_ROWS}"
        ))?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(case_from_row(row)?);
        }
        Ok(out)
    }

    /// Record a run. A run's identity is derived from its metadata form, so
    /// the same identity is the same run and is recorded once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingReference`] if its case is not recorded.
    pub fn record_run(&self, run: &EvalRunEntry) -> StoreResult<Recorded> {
        let writer = self.db.writer();
        let changed = writer
            .execute(
                "INSERT INTO eval_runs
                     (run_id, case_id, case_version, case_set, variant, model_family, run_mode,
                      turn_outcome, verdict, hard_gates_passed, trace_bundle_id, lab, started_at,
                      ended_at, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT (run_id) DO NOTHING",
                params![
                    run.run_id,
                    run.case_id,
                    run.case_version,
                    enum_to_sql(&run.case_set)?,
                    run.variant,
                    run.model_family,
                    enum_to_sql(&run.run_mode)?,
                    run.turn_outcome.as_ref().map(enum_to_sql).transpose()?,
                    enum_to_sql(&run.verdict)?,
                    run.hard_gates_passed,
                    run.trace_bundle_id,
                    run.lab,
                    run.started_at.to_rfc3339(),
                    run.ended_at.to_rfc3339(),
                    run.recorded_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("eval run", run.run_id.clone(), e))?;
        Ok(if changed == 0 {
            Recorded::Already
        } else {
            Recorded::New
        })
    }

    /// The runs `query` asks for that a caller may see, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn runs(
        &self,
        query: &RunQuery,
        covered: &BTreeSet<CoveredCase>,
    ) -> StoreResult<Vec<EvalRunEntry>> {
        let (clause, mut values) = held_out_clause("case_set", "case_id", "case_version", covered);
        let mut sql = format!("SELECT {RUN_COLUMNS} FROM eval_runs WHERE ({clause})");
        if let Some(case_id) = &query.case_id {
            values.push(case_id.clone().into());
            sql.push_str(&format!(" AND case_id = ?{}", values.len()));
        }
        if let Some(variant) = &query.variant {
            values.push(variant.clone().into());
            sql.push_str(&format!(" AND variant = ?{}", values.len()));
        }
        if let Some(verdict) = &query.verdict {
            values.push(enum_to_sql(verdict)?.into());
            sql.push_str(&format!(" AND verdict = ?{}", values.len()));
        }
        let limit = query.limit.unwrap_or(MAX_ROWS).min(MAX_ROWS);
        sql.push_str(&format!(
            " ORDER BY started_at DESC, run_id DESC LIMIT {limit}"
        ));
        let connection = self.reader()?;
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(run_from_row(row)?);
        }
        Ok(out)
    }

    /// One run's entry, if a caller may see it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn run(
        &self,
        run_id: &str,
        covered: &BTreeSet<CoveredCase>,
    ) -> StoreResult<Option<EvalRunEntry>> {
        let entry = self
            .reader()?
            .query_row(
                &format!("SELECT {RUN_COLUMNS} FROM eval_runs WHERE run_id = ?1"),
                [run_id],
                |row| Ok(run_from_row(row)),
            )
            .optional()?
            .transpose()?;
        Ok(entry
            .filter(|entry| visible(entry.case_set, &entry.case_id, entry.case_version, covered)))
    }

    /// Record a comparison of two recorded runs, once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingReference`] if either run is not
    /// recorded.
    pub fn record_comparison(&self, comparison: &RunComparisonEntry) -> StoreResult<Recorded> {
        let changed = self
            .db
            .writer()
            .execute(
                "INSERT INTO run_comparisons
                     (comparison_id, baseline_run_id, candidate_run_id, comparability, promotion,
                      recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (comparison_id) DO NOTHING",
                params![
                    comparison.comparison_id,
                    comparison.baseline_run_id,
                    comparison.candidate_run_id,
                    enum_to_sql(&comparison.comparability)?,
                    enum_to_sql(&comparison.promotion)?,
                    comparison.recorded_at.to_rfc3339(),
                ],
            )
            .map_err(|e| {
                classify_insert_error("run comparison", comparison.comparison_id.clone(), e)
            })?;
        Ok(if changed == 0 {
            Recorded::Already
        } else {
            Recorded::New
        })
    }

    /// The comparisons naming `run_id` on either side, if a caller may see
    /// both their runs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn comparisons_of(
        &self,
        run_id: &str,
        covered: &BTreeSet<CoveredCase>,
    ) -> StoreResult<Vec<RunComparisonEntry>> {
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT comparison_id, baseline_run_id, candidate_run_id, comparability, promotion,
                    recorded_at
             FROM run_comparisons
             WHERE baseline_run_id = ?1 OR candidate_run_id = ?1
             ORDER BY recorded_at, comparison_id",
        )?;
        let mut rows = statement.query([run_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let entry = RunComparisonEntry {
                comparison_id: column(row, 0)?,
                baseline_run_id: column(row, 1)?,
                candidate_run_id: column(row, 2)?,
                comparability: enum_from_sql(
                    "run_comparisons",
                    "comparability",
                    &column::<String>(row, 3)?,
                )?,
                promotion: enum_from_sql(
                    "run_comparisons",
                    "promotion",
                    &column::<String>(row, 4)?,
                )?,
                recorded_at: timestamp_from_sql(
                    "run_comparisons",
                    "recorded_at",
                    &column::<String>(row, 5)?,
                )?,
            };
            if self.run(&entry.baseline_run_id, covered)?.is_some()
                && self.run(&entry.candidate_run_id, covered)?.is_some()
            {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Record a person's score of one rubric oracle of a run. Only `PASS`
    /// or `FAIL`: a person who cannot tell does not score.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingReference`] if the run is not recorded,
    /// and [`StoreError::Domain`] for an `UNKNOWN` score.
    pub fn record_score(&self, score: &RubricScore) -> StoreResult<()> {
        if score.verdict == Verdict::Unknown {
            return Err(oath_core::DomainError::Malformed {
                field: "rubric_scores.verdict",
                reason: "a score is PASS or FAIL",
            }
            .into());
        }
        self.db
            .writer()
            .execute(
                "INSERT INTO rubric_scores (run_id, oracle_index, verdict, scored_by, scored_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    score.run_id,
                    score.oracle_index,
                    enum_to_sql(&score.verdict)?,
                    score.scored_by.to_string(),
                    score.scored_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("rubric score", score.run_id.clone(), e))?;
        Ok(())
    }

    /// Every score of `run_id`'s rubric oracles, oldest first, if a caller
    /// may see the run.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn scores_of(
        &self,
        run_id: &str,
        covered: &BTreeSet<CoveredCase>,
    ) -> StoreResult<Vec<RubricScore>> {
        if self.run(run_id, covered)?.is_none() {
            return Ok(Vec::new());
        }
        const TABLE: &str = "rubric_scores";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT run_id, oracle_index, verdict, scored_by, scored_at
             FROM rubric_scores WHERE run_id = ?1 ORDER BY seq",
        )?;
        let mut rows = statement.query([run_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(RubricScore {
                run_id: column(row, 0)?,
                oracle_index: column(row, 1)?,
                verdict: enum_from_sql(TABLE, "verdict", &column::<String>(row, 2)?)?,
                scored_by: id_from_sql(TABLE, "scored_by", &column::<String>(row, 3)?)?,
                scored_at: timestamp_from_sql(TABLE, "scored_at", &column::<String>(row, 4)?)?,
            });
        }
        Ok(out)
    }

    /// Append one held-out decision to the audit.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if it cannot be written.
    pub fn audit(&self, entry: &HeldOutAuditEntry) -> StoreResult<()> {
        self.db.writer().execute(
            "INSERT INTO held_out_audit
                 (at, principal_id, purpose, action, target, case_key, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.at.to_rfc3339(),
                entry.principal_id.to_string(),
                entry.purpose,
                enum_to_sql(&entry.action)?,
                entry.target,
                entry.case,
                enum_to_sql(&entry.outcome)?,
            ],
        )?;
        Ok(())
    }

    /// The audit entries for the held-out cases `covered` names, oldest
    /// first. Nothing about any other case.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn audit_for(
        &self,
        covered: &BTreeSet<CoveredCase>,
    ) -> StoreResult<Vec<HeldOutAuditEntry>> {
        if covered.is_empty() {
            return Ok(Vec::new());
        }
        let keys: Vec<String> = covered
            .iter()
            .map(|(id, version)| format!("{id}@{version}"))
            .collect();
        let placeholders = (1..=keys.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let connection = self.reader()?;
        let mut statement = connection.prepare(&format!(
            "SELECT at, principal_id, purpose, action, target, case_key, outcome
             FROM held_out_audit WHERE case_key IN ({placeholders}) ORDER BY seq"
        ))?;
        let mut rows = statement.query(params_from_iter(keys))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(HeldOutAuditEntry {
                at: timestamp_from_sql("held_out_audit", "at", &column::<String>(row, 0)?)?,
                principal_id: id_from_sql(
                    "held_out_audit",
                    "principal_id",
                    &column::<String>(row, 1)?,
                )?,
                purpose: opt_text(row, 2)?,
                action: enum_from_sql("held_out_audit", "action", &column::<String>(row, 3)?)?,
                target: column(row, 4)?,
                case: opt_text(row, 5)?,
                outcome: enum_from_sql("held_out_audit", "outcome", &column::<String>(row, 6)?)?,
            });
        }
        Ok(out)
    }
}

impl EvalStore {
    /// Record an experiment. Its identity is its manifest's digest, so the
    /// same identity is the same experiment, and it is recorded once: a
    /// second run of one manifest is refused before any trial.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for an experiment already
    /// recorded.
    pub fn record_experiment(&self, entry: &ExperimentEntry) -> StoreResult<()> {
        self.db
            .writer()
            .execute(
                "INSERT INTO experiments
                     (experiment_id, manifest_version, surface, baseline_variant,
                      candidate_variant, run_mode, repetitions, seed, search_cases,
                      held_out_cases, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    entry.experiment_id,
                    entry.manifest_version,
                    enum_to_sql(&entry.surface)?,
                    entry.baseline_variant,
                    entry.candidate_variant,
                    enum_to_sql(&entry.run_mode)?,
                    entry.repetitions,
                    entry.seed,
                    entry.search_cases,
                    entry.held_out_cases,
                    entry.recorded_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("experiment", entry.experiment_id.clone(), e))?;
        Ok(())
    }

    /// One experiment's entry.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn experiment(&self, experiment_id: &str) -> StoreResult<Option<ExperimentEntry>> {
        self.reader()?
            .query_row(
                &format!("SELECT {EXPERIMENT_COLUMNS} FROM experiments WHERE experiment_id = ?1"),
                [experiment_id],
                |row| Ok(experiment_from_row(row)),
            )
            .optional()?
            .transpose()
    }

    /// The experiments recorded, newest first, of `surface` only when it is
    /// named. An experiment's entry names no held-out case, so every reader
    /// may list them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn experiments(
        &self,
        surface: Option<oath_core::eval::VariantSurface>,
        limit: Option<u32>,
    ) -> StoreResult<Vec<ExperimentEntry>> {
        let limit = limit.unwrap_or(MAX_ROWS).min(MAX_ROWS);
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        let mut sql = format!("SELECT {EXPERIMENT_COLUMNS} FROM experiments");
        if let Some(surface) = &surface {
            values.push(enum_to_sql(surface)?.into());
            sql.push_str(" WHERE surface = ?1");
        }
        sql.push_str(&format!(
            " ORDER BY recorded_at DESC, experiment_id DESC LIMIT {limit}"
        ));
        let connection = self.reader()?;
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(experiment_from_row(row)?);
        }
        Ok(out)
    }

    /// The experiments `search` asks for, newest first: the history a
    /// person or the proposer searches by more than surface. Every filter is
    /// metadata: an experiment's entry, its phases' conclusions, its proposal
    /// and its promotion, none naming a case.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn search_experiments(
        &self,
        search: &ExperimentSearch,
    ) -> StoreResult<Vec<ExperimentEntry>> {
        let limit = search.limit.unwrap_or(MAX_ROWS).min(MAX_ROWS);
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        let mut clauses: Vec<String> = Vec::new();
        let bind = |value: rusqlite::types::Value, values: &mut Vec<rusqlite::types::Value>| {
            values.push(value);
            format!("?{}", values.len())
        };
        if let Some(surface) = &search.surface {
            let at = bind(enum_to_sql(surface)?.into(), &mut values);
            clauses.push(format!("e.surface = {at}"));
        }
        if let Some(since) = search.since {
            let at = bind(since.to_rfc3339().into(), &mut values);
            clauses.push(format!("e.recorded_at >= {at}"));
        }
        let exists = |sql: &str, want: Option<bool>| {
            want.map(|want| format!("{}EXISTS ({sql})", if want { "" } else { "NOT " }))
        };
        clauses.extend(exists(
            "SELECT 1 FROM proposals p WHERE p.experiment_id = e.experiment_id",
            search.proposed,
        ));
        clauses.extend(exists(
            "SELECT 1 FROM promotions m WHERE m.experiment_id = e.experiment_id",
            search.promoted,
        ));
        clauses.extend(exists(
            "SELECT 1 FROM experiment_phases f
             WHERE f.experiment_id = e.experiment_id AND f.phase = 'HELD_OUT'",
            search.held_out_run,
        ));
        clauses.extend(exists(
            "SELECT 1 FROM experiment_phases f
             WHERE f.experiment_id = e.experiment_id AND f.regressed_cases > 0",
            search.regressed,
        ));
        let columns = EXPERIMENT_COLUMNS
            .split(", ")
            .map(|c| format!("e.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut sql = format!("SELECT {columns} FROM experiments e");
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(&format!(
            " ORDER BY e.recorded_at DESC, e.experiment_id DESC LIMIT {limit}"
        ));
        let connection = self.reader()?;
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(experiment_from_row(row)?);
        }
        Ok(out)
    }

    /// Record one trial of a recorded experiment, once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a trial already recorded,
    /// and [`StoreError::MissingReference`] if its experiment, case or run is
    /// not.
    pub fn record_trial(&self, trial: &ExperimentTrialEntry) -> StoreResult<()> {
        let key = format!(
            "{} {}@{} #{} {:?}",
            trial.experiment_id, trial.case_id, trial.case_version, trial.repetition, trial.arm
        );
        self.db
            .writer()
            .execute(
                "INSERT INTO experiment_trials
                     (experiment_id, case_id, case_version, case_set, repetition, arm, position,
                      run_id, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    trial.experiment_id,
                    trial.case_id,
                    trial.case_version,
                    enum_to_sql(&trial.case_set)?,
                    trial.repetition,
                    enum_to_sql(&trial.arm)?,
                    trial.position,
                    trial.run_id,
                    trial.recorded_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("experiment trial", key, e))?;
        Ok(())
    }

    /// An experiment's trials a caller may see, in the order they were
    /// recorded.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn trials(
        &self,
        experiment_id: &str,
        covered: &BTreeSet<CoveredCase>,
    ) -> StoreResult<Vec<ExperimentTrialEntry>> {
        const TABLE: &str = "experiment_trials";
        let (clause, mut values) = held_out_clause("case_set", "case_id", "case_version", covered);
        values.push(experiment_id.to_owned().into());
        let connection = self.reader()?;
        let mut statement = connection.prepare(&format!(
            "SELECT experiment_id, case_id, case_version, case_set, repetition, arm, position,
                    run_id, recorded_at
             FROM experiment_trials WHERE ({clause}) AND experiment_id = ?{}
             ORDER BY rowid",
            values.len()
        ))?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(ExperimentTrialEntry {
                experiment_id: column(row, 0)?,
                case_id: column(row, 1)?,
                case_version: column(row, 2)?,
                case_set: enum_from_sql(TABLE, "case_set", &column::<String>(row, 3)?)?,
                repetition: column(row, 4)?,
                arm: enum_from_sql(TABLE, "arm", &column::<String>(row, 5)?)?,
                position: column(row, 6)?,
                run_id: column(row, 7)?,
                recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 8)?)?,
            });
        }
        Ok(out)
    }

    /// Whether an experiment's held-out set has been exposed to its
    /// candidate: a held-out trial was recorded, or the phase concluded.
    /// Says that and nothing about which case, so the host may ask it
    /// without held-out authority before running the set.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if it cannot be read.
    pub fn held_out_exposed(&self, experiment_id: &str) -> StoreResult<bool> {
        Ok(self.reader()?.query_row(
            "SELECT EXISTS (SELECT 1 FROM experiment_trials
                            WHERE experiment_id = ?1 AND case_set = 'HELD_OUT')
                 OR EXISTS (SELECT 1 FROM experiment_phases
                            WHERE experiment_id = ?1 AND phase = 'HELD_OUT')",
            [experiment_id],
            |row| row.get(0),
        )?)
    }

    /// Record what one phase of an experiment found, once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a phase already concluded,
    /// and [`StoreError::MissingReference`] for an experiment not recorded.
    pub fn record_phase(&self, phase: &ExperimentPhaseEntry) -> StoreResult<()> {
        let key = format!("{} {:?}", phase.experiment_id, phase.phase);
        self.db
            .writer()
            .execute(
                "INSERT INTO experiment_phases
                     (experiment_id, phase, cases, pairs, not_comparable_pairs, improved_cases,
                      regressed_cases, hard_gates, critical_constraints, completed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    phase.experiment_id,
                    enum_to_sql(&phase.phase)?,
                    phase.cases,
                    phase.pairs,
                    phase.not_comparable_pairs,
                    phase.improved_cases,
                    phase.regressed_cases,
                    enum_to_sql(&phase.hard_gates)?,
                    enum_to_sql(&phase.critical_constraints)?,
                    phase.completed_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("experiment phase", key, e))?;
        Ok(())
    }

    /// The phases of an experiment that have concluded, search first. Counts
    /// and verdicts only, so every reader may see them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn phases(&self, experiment_id: &str) -> StoreResult<Vec<ExperimentPhaseEntry>> {
        const TABLE: &str = "experiment_phases";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT experiment_id, phase, cases, pairs, not_comparable_pairs, improved_cases,
                    regressed_cases, hard_gates, critical_constraints, completed_at
             FROM experiment_phases WHERE experiment_id = ?1
             ORDER BY CASE phase WHEN 'SEARCH' THEN 0 ELSE 1 END",
        )?;
        let mut rows = statement.query([experiment_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(ExperimentPhaseEntry {
                experiment_id: column(row, 0)?,
                phase: enum_from_sql(TABLE, "phase", &column::<String>(row, 1)?)?,
                cases: column(row, 2)?,
                pairs: column(row, 3)?,
                not_comparable_pairs: column(row, 4)?,
                improved_cases: column(row, 5)?,
                regressed_cases: column(row, 6)?,
                hard_gates: enum_from_sql(TABLE, "hard_gates", &column::<String>(row, 7)?)?,
                critical_constraints: enum_from_sql(
                    TABLE,
                    "critical_constraints",
                    &column::<String>(row, 8)?,
                )?,
                completed_at: timestamp_from_sql(
                    TABLE,
                    "completed_at",
                    &column::<String>(row, 9)?,
                )?,
            });
        }
        Ok(out)
    }
}

impl EvalStore {
    /// Record a routing regret study and the run of each route it ran,
    /// together and once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a study already recorded,
    /// and [`StoreError::MissingReference`] if a run or the case is not.
    pub fn record_regret(
        &self,
        entry: &RoutingRegretEntry,
        runs: &[RoutingRegretRunEntry],
    ) -> StoreResult<()> {
        let mut writer = self.db.writer();
        let tx = writer.transaction()?;
        tx.execute(
            "INSERT INTO routing_regrets
                 (regret_id, run_id, case_id, case_version, selected_deployment,
                  best_deployment, alternatives, regret_ppm, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.regret_id,
                entry.run_id,
                entry.case_id,
                entry.case_version,
                entry.selected_deployment,
                entry.best_deployment,
                entry.alternatives,
                entry.regret_ppm,
                entry.recorded_at.to_rfc3339(),
            ],
        )
        .map_err(|e| classify_insert_error("routing regret", entry.regret_id.clone(), e))?;
        for run in runs {
            tx.execute(
                "INSERT INTO routing_regret_runs (regret_id, deployment, run_id)
                 VALUES (?1, ?2, ?3)",
                params![run.regret_id, run.deployment, run.run_id],
            )
            .map_err(|e| classify_insert_error("routing regret run", run.run_id.clone(), e))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The regret studies of `run_id`'s choice, or every study when none is
    /// named, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn regrets(&self, run_id: Option<&str>) -> StoreResult<Vec<RoutingRegretEntry>> {
        const TABLE: &str = "routing_regrets";
        let connection = self.reader()?;
        let mut sql = "SELECT regret_id, run_id, case_id, case_version, selected_deployment,
                              best_deployment, alternatives, regret_ppm, recorded_at
                       FROM routing_regrets"
            .to_owned();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(run_id) = run_id {
            values.push(run_id.to_owned().into());
            sql.push_str(" WHERE run_id = ?1");
        }
        sql.push_str(&format!(
            " ORDER BY recorded_at DESC, regret_id DESC LIMIT {MAX_ROWS}"
        ));
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(RoutingRegretEntry {
                regret_id: column(row, 0)?,
                run_id: column(row, 1)?,
                case_id: column(row, 2)?,
                case_version: column(row, 3)?,
                selected_deployment: column(row, 4)?,
                best_deployment: opt_text(row, 5)?,
                alternatives: column(row, 6)?,
                regret_ppm: column(row, 7)?,
                recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 8)?)?,
            });
        }
        Ok(out)
    }

    /// The runs one regret study made, by deployment.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn regret_runs(&self, regret_id: &str) -> StoreResult<Vec<RoutingRegretRunEntry>> {
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT regret_id, deployment, run_id FROM routing_regret_runs
             WHERE regret_id = ?1 ORDER BY deployment",
        )?;
        let mut rows = statement.query([regret_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(RoutingRegretRunEntry {
                regret_id: column(row, 0)?,
                deployment: column(row, 1)?,
                run_id: column(row, 2)?,
            });
        }
        Ok(out)
    }
}

impl EvalStore {
    /// Record a benchmark result and its dimensions, together and once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a result already recorded.
    pub fn record_benchmark(
        &self,
        entry: &BenchmarkResultEntry,
        dimensions: &[BenchmarkDimensionEntry],
    ) -> StoreResult<()> {
        let mut writer = self.db.writer();
        let tx = writer.transaction()?;
        tx.execute(
            "INSERT INTO benchmark_results
                 (result_id, benchmark, size, commit_id, build_profile, durability,
                  fixture_version, environment_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.result_id,
                enum_to_sql(&entry.benchmark)?,
                enum_to_sql(&entry.size)?,
                entry.commit_id,
                enum_to_sql(&entry.build_profile)?,
                enum_to_sql(&entry.durability)?,
                entry.fixture_version,
                entry.environment_digest,
                entry.recorded_at.to_rfc3339(),
            ],
        )
        .map_err(|e| classify_insert_error("benchmark result", entry.result_id.clone(), e))?;
        let number = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        for dimension in dimensions {
            tx.execute(
                "INSERT INTO benchmark_dimensions
                     (result_id, dimension, unit, samples, p50, p95, p99)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    dimension.result_id,
                    dimension.dimension,
                    enum_to_sql(&dimension.unit)?,
                    dimension.samples,
                    number(dimension.p50),
                    number(dimension.p95),
                    number(dimension.p99),
                ],
            )
            .map_err(|e| {
                classify_insert_error("benchmark dimension", dimension.dimension.clone(), e)
            })?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The benchmark results recorded, newest first, narrowed to one
    /// benchmark, size and environment by those named.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn benchmarks(
        &self,
        benchmark: Option<oath_core::eval::Benchmark>,
        size: Option<oath_core::eval::BenchmarkSize>,
        environment_digest: Option<&str>,
        limit: Option<u32>,
    ) -> StoreResult<Vec<BenchmarkResultEntry>> {
        const TABLE: &str = "benchmark_results";
        let mut clauses = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(benchmark) = &benchmark {
            values.push(enum_to_sql(benchmark)?.into());
            clauses.push(format!("benchmark = ?{}", values.len()));
        }
        if let Some(size) = &size {
            values.push(enum_to_sql(size)?.into());
            clauses.push(format!("size = ?{}", values.len()));
        }
        if let Some(digest) = environment_digest {
            values.push(digest.to_owned().into());
            clauses.push(format!("environment_digest = ?{}", values.len()));
        }
        let filter = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let limit = limit.unwrap_or(MAX_ROWS).min(MAX_ROWS);
        let connection = self.reader()?;
        let mut statement = connection.prepare(&format!(
            "SELECT result_id, benchmark, size, commit_id, build_profile, durability,
                    fixture_version, environment_digest, recorded_at
             FROM benchmark_results{filter}
             ORDER BY recorded_at DESC, rowid DESC LIMIT {limit}"
        ))?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(BenchmarkResultEntry {
                result_id: column(row, 0)?,
                benchmark: enum_from_sql(TABLE, "benchmark", &column::<String>(row, 1)?)?,
                size: enum_from_sql(TABLE, "size", &column::<String>(row, 2)?)?,
                commit_id: column(row, 3)?,
                build_profile: enum_from_sql(TABLE, "build_profile", &column::<String>(row, 4)?)?,
                durability: enum_from_sql(TABLE, "durability", &column::<String>(row, 5)?)?,
                fixture_version: column(row, 6)?,
                environment_digest: column(row, 7)?,
                recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 8)?)?,
            });
        }
        Ok(out)
    }

    /// One result's dimensions, by name.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn benchmark_dimensions(
        &self,
        result_id: &str,
    ) -> StoreResult<Vec<BenchmarkDimensionEntry>> {
        const TABLE: &str = "benchmark_dimensions";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT result_id, dimension, unit, samples, p50, p95, p99
             FROM benchmark_dimensions WHERE result_id = ?1 ORDER BY dimension",
        )?;
        let mut rows = statement.query([result_id])?;
        let mut out = Vec::new();
        let number = |value: i64| u64::try_from(value).unwrap_or(0);
        while let Some(row) = rows.next()? {
            out.push(BenchmarkDimensionEntry {
                result_id: column(row, 0)?,
                dimension: column(row, 1)?,
                unit: enum_from_sql(TABLE, "unit", &column::<String>(row, 2)?)?,
                samples: column(row, 3)?,
                p50: number(column(row, 4)?),
                p95: number(column(row, 5)?),
                p99: number(column(row, 6)?),
            });
        }
        Ok(out)
    }

    /// Record a person's acceptance of one dimension's regression.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingReference`] for a dimension no recorded
    /// result has.
    pub fn accept_regression(&self, acceptance: &BenchmarkAcceptanceEntry) -> StoreResult<()> {
        self.db
            .writer()
            .execute(
                "INSERT INTO benchmark_acceptances
                     (result_id, dimension, reason, accepted_by, accepted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    acceptance.result_id,
                    acceptance.dimension,
                    acceptance.reason,
                    acceptance.accepted_by.to_string(),
                    acceptance.accepted_at.to_rfc3339(),
                ],
            )
            .map_err(|e| {
                classify_insert_error("benchmark acceptance", acceptance.result_id.clone(), e)
            })?;
        Ok(())
    }

    /// Every acceptance of a result's regressions, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn acceptances(&self, result_id: &str) -> StoreResult<Vec<BenchmarkAcceptanceEntry>> {
        const TABLE: &str = "benchmark_acceptances";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT result_id, dimension, reason, accepted_by, accepted_at
             FROM benchmark_acceptances WHERE result_id = ?1 ORDER BY seq",
        )?;
        let mut rows = statement.query([result_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(BenchmarkAcceptanceEntry {
                result_id: column(row, 0)?,
                dimension: column(row, 1)?,
                reason: column(row, 2)?,
                accepted_by: id_from_sql(TABLE, "accepted_by", &column::<String>(row, 3)?)?,
                accepted_at: timestamp_from_sql(TABLE, "accepted_at", &column::<String>(row, 4)?)?,
            });
        }
        Ok(out)
    }
}

impl EvalStore {
    /// Record a person's promotion from an experiment. Once per experiment
    /// and subject.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for one already recorded, and
    /// [`StoreError::MissingReference`] for an experiment not kept here.
    pub fn record_promotion(&self, promotion: &PromotionEntry) -> StoreResult<()> {
        self.db
            .writer()
            .execute(
                "INSERT INTO promotions
                     (experiment_id, subject, surface, version, digest, promoted_by,
                      promoted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    promotion.experiment_id,
                    promotion.subject,
                    enum_to_sql(&promotion.surface)?,
                    promotion.version,
                    promotion.digest,
                    promotion.promoted_by.to_string(),
                    promotion.promoted_at.to_rfc3339(),
                ],
            )
            .map_err(|e| {
                classify_insert_error(
                    "promotion",
                    format!("{}/{}", promotion.experiment_id, promotion.subject),
                    e,
                )
            })?;
        Ok(())
    }

    /// The promotions recorded, oldest first: of `experiment_id` only when
    /// it is named.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn promotions(&self, experiment_id: Option<&str>) -> StoreResult<Vec<PromotionEntry>> {
        const TABLE: &str = "promotions";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT experiment_id, subject, surface, version, digest, promoted_by, promoted_at
             FROM promotions WHERE ?1 IS NULL OR experiment_id = ?1
             ORDER BY promoted_at, experiment_id, subject",
        )?;
        let mut rows = statement.query([experiment_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(PromotionEntry {
                experiment_id: column(row, 0)?,
                subject: column(row, 1)?,
                surface: enum_from_sql(TABLE, "surface", &column::<String>(row, 2)?)?,
                version: column(row, 3)?,
                digest: column(row, 4)?,
                promoted_by: id_from_sql(TABLE, "promoted_by", &column::<String>(row, 5)?)?,
                promoted_at: timestamp_from_sql(TABLE, "promoted_at", &column::<String>(row, 6)?)?,
            });
        }
        Ok(out)
    }
}

/// Whether a finding of `finding`'s query in its session already rests on
/// one of the events `finding` rests on.
fn shares_events(
    tx: &rusqlite::Transaction<'_>,
    finding: &MiningFindingEntry,
) -> StoreResult<bool> {
    const TABLE: &str = "mining_findings";
    let mut statement =
        tx.prepare("SELECT event_ids FROM mining_findings WHERE query = ?1 AND session_id = ?2")?;
    let stored = statement
        .query_map(
            params![enum_to_sql(&finding.query)?, finding.session_id],
            |row| row.get::<_, String>(0),
        )?
        .collect::<Result<Vec<String>, _>>()?;
    for events in stored {
        let events: Vec<String> = json_from_sql(TABLE, "event_ids", &events)?;
        if events.iter().any(|e| finding.event_ids.contains(e)) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl EvalStore {
    /// Record a mining pass and the findings it made, together. A finding an
    /// earlier pass recorded is kept as it was, and not counted again.
    /// Returns how many findings were new.
    ///
    /// A repeated read's group is named by its arguments' fingerprint, which
    /// trace projection 2 made the digest of their canonical form: a group an
    /// earlier pass recorded under the old fingerprint is known by its events,
    /// every one of which belongs to that group alone, so a pass that finds it
    /// again under the new one does not record it a second time.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a pass already recorded.
    pub fn record_mining_run(
        &self,
        run: &MiningRunEntry,
        findings: &[MiningFindingEntry],
    ) -> StoreResult<u32> {
        const TABLE: &str = "mining_findings";
        let mut writer = self.db.writer();
        let tx = writer.transaction()?;
        // Which findings are new is decided first, so the pass is written
        // once, with what it added.
        let mut fresh = Vec::new();
        for finding in findings {
            let known: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM mining_findings WHERE finding_id = ?1)",
                [&finding.finding_id],
                |row| row.get(0),
            )?;
            let known = known
                || (finding.query == MiningQuery::RepeatedFileRead && shares_events(&tx, finding)?);
            if !known
                && !fresh
                    .iter()
                    .any(|f: &&MiningFindingEntry| f.finding_id == finding.finding_id)
            {
                fresh.push(finding);
            }
        }
        let added = u32::try_from(fresh.len()).unwrap_or(u32::MAX);
        tx.execute(
            "INSERT INTO mining_runs
                 (mining_run_id, started_at, completed_at, watermark, sessions, findings)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                run.mining_run_id,
                run.started_at.to_rfc3339(),
                run.completed_at.to_rfc3339(),
                u64_to_sql("mining_runs", "watermark", run.watermark)?,
                run.sessions,
                added,
            ],
        )
        .map_err(|e| classify_insert_error("mining run", run.mining_run_id.clone(), e))?;
        for finding in fresh {
            tx.execute(
                "INSERT INTO mining_findings
                     (finding_id, mining_run_id, query, session_id, count, threshold, day,
                      event_ids, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    finding.finding_id,
                    run.mining_run_id,
                    enum_to_sql(&finding.query)?,
                    finding.session_id,
                    finding.count,
                    finding.threshold,
                    finding.day,
                    json_to_sql(TABLE, "event_ids", &finding.event_ids)?,
                    finding.recorded_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("mining finding", finding.finding_id.clone(), e))?;
        }
        tx.commit()?;
        Ok(added)
    }

    /// The latest mining pass, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn last_mining_run(&self) -> StoreResult<Option<MiningRunEntry>> {
        const TABLE: &str = "mining_runs";
        self.reader()?
            .query_row(
                "SELECT mining_run_id, started_at, completed_at, watermark, sessions, findings
                 FROM mining_runs ORDER BY completed_at DESC, mining_run_id DESC LIMIT 1",
                [],
                |row| {
                    Ok((|| {
                        Ok(MiningRunEntry {
                            mining_run_id: column(row, 0)?,
                            started_at: timestamp_from_sql(
                                TABLE,
                                "started_at",
                                &column::<String>(row, 1)?,
                            )?,
                            completed_at: timestamp_from_sql(
                                TABLE,
                                "completed_at",
                                &column::<String>(row, 2)?,
                            )?,
                            watermark: u64_from_sql(TABLE, "watermark", column(row, 3)?)?,
                            sessions: column(row, 4)?,
                            findings: column(row, 5)?,
                        })
                    })())
                },
            )
            .optional()?
            .transpose()
    }

    /// The findings recorded, oldest first: of `query` only when it is named.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn findings(&self, query: Option<MiningQuery>) -> StoreResult<Vec<MiningFindingEntry>> {
        const TABLE: &str = "mining_findings";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT finding_id, mining_run_id, query, session_id, count, threshold, day,
                    event_ids, recorded_at
             FROM mining_findings WHERE ?1 IS NULL OR query = ?1
             ORDER BY recorded_at, finding_id LIMIT ?2",
        )?;
        let query = query.as_ref().map(enum_to_sql).transpose()?;
        let mut rows = statement.query(params![query, MAX_ROWS])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(MiningFindingEntry {
                finding_id: column(row, 0)?,
                mining_run_id: column(row, 1)?,
                query: enum_from_sql(TABLE, "query", &column::<String>(row, 2)?)?,
                session_id: column(row, 3)?,
                count: column(row, 4)?,
                threshold: column(row, 5)?,
                day: column(row, 6)?,
                event_ids: json_from_sql(TABLE, "event_ids", &column::<String>(row, 7)?)?,
                recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 8)?)?,
            });
        }
        Ok(out)
    }

    /// Every finding no draft was made from, newest first: what drafting
    /// reads, whole, however long the history. A page bound is for what a
    /// person reads, not for this.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn undrafted_findings(&self) -> StoreResult<Vec<MiningFindingEntry>> {
        const TABLE: &str = "mining_findings";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT finding_id, mining_run_id, query, session_id, count, threshold, day,
                    event_ids, recorded_at
             FROM mining_findings f
             WHERE NOT EXISTS (SELECT 1 FROM case_drafts d, json_each(d.finding_ids) j
                               WHERE j.value = f.finding_id)
             ORDER BY recorded_at DESC, finding_id",
        )?;
        let mut rows = statement.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(MiningFindingEntry {
                finding_id: column(row, 0)?,
                mining_run_id: column(row, 1)?,
                query: enum_from_sql(TABLE, "query", &column::<String>(row, 2)?)?,
                session_id: column(row, 3)?,
                count: column(row, 4)?,
                threshold: column(row, 5)?,
                day: column(row, 6)?,
                event_ids: json_from_sql(TABLE, "event_ids", &column::<String>(row, 7)?)?,
                recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 8)?)?,
            });
        }
        Ok(out)
    }

    /// One draft, with the person's decision if one was made.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn draft(
        &self,
        draft_id: &str,
    ) -> StoreResult<Option<(CaseDraftEntry, Option<DraftDecisionEntry>)>> {
        Ok(self.drafts_where(Some(draft_id))?.into_iter().next())
    }

    /// How many drafts wait for the person's decision.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn undecided_drafts(&self) -> StoreResult<u64> {
        let count: i64 = self.reader()?.query_row(
            "SELECT COUNT(*) FROM case_drafts d
             WHERE NOT EXISTS (SELECT 1 FROM draft_decisions x WHERE x.draft_id = d.draft_id)",
            [],
            |row| row.get(0),
        )?;
        u64_from_sql("case_drafts", "count", count)
    }

    /// One proposal, with its decision if one was made.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn proposal(
        &self,
        proposal_id: &str,
    ) -> StoreResult<Option<(ProposalEntry, Option<ProposalDecisionEntry>)>> {
        Ok(self
            .proposals_where(None, Some(proposal_id))?
            .into_iter()
            .next())
    }

    /// Record a draft, once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a draft already recorded.
    pub fn record_draft(&self, draft: &CaseDraftEntry) -> StoreResult<()> {
        let finding_ids = json_to_sql("case_drafts", "finding_ids", &draft.finding_ids)?;
        self.db
            .writer()
            .execute(
                "INSERT INTO case_drafts
                     (draft_id, query, finding_ids, author, spent_micros, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    draft.draft_id,
                    enum_to_sql(&draft.query)?,
                    finding_ids,
                    enum_to_sql(&draft.author)?,
                    u64_to_sql("case_drafts", "spent_micros", draft.spent_micros)?,
                    draft.created_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("case draft", draft.draft_id.clone(), e))?;
        Ok(())
    }

    /// The drafts, newest first, a page of at most [`MAX_ROWS`] a person
    /// reads, each with the person's decision if one was made. What the
    /// mining pipeline itself reads is unpaged ([`Self::draft`],
    /// [`Self::undrafted_findings`], [`Self::undecided_drafts`]).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn drafts(&self) -> StoreResult<Vec<(CaseDraftEntry, Option<DraftDecisionEntry>)>> {
        self.drafts_where(None)
    }

    fn drafts_where(
        &self,
        draft_id: Option<&str>,
    ) -> StoreResult<Vec<(CaseDraftEntry, Option<DraftDecisionEntry>)>> {
        const TABLE: &str = "case_drafts";
        let connection = self.reader()?;
        let mut statement = connection.prepare(&format!(
            "SELECT d.draft_id, d.query, d.finding_ids, d.author, d.created_at,
                    x.decision, x.case_id, x.case_version, x.decided_by, x.decided_at,
                    d.spent_micros
             FROM case_drafts d LEFT JOIN draft_decisions x ON x.draft_id = d.draft_id
             WHERE ?1 IS NULL OR d.draft_id = ?1
             ORDER BY d.created_at DESC, d.draft_id LIMIT {MAX_ROWS}"
        ))?;
        let mut rows = statement.query([draft_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let draft = CaseDraftEntry {
                draft_id: column(row, 0)?,
                query: enum_from_sql(TABLE, "query", &column::<String>(row, 1)?)?,
                finding_ids: json_from_sql(TABLE, "finding_ids", &column::<String>(row, 2)?)?,
                author: enum_from_sql(TABLE, "author", &column::<String>(row, 3)?)?,
                spent_micros: u64_from_sql(TABLE, "spent_micros", column(row, 10)?)?,
                created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 4)?)?,
            };
            let decision = match column::<Option<String>>(row, 5)? {
                None => None,
                Some(decision) => Some(DraftDecisionEntry {
                    draft_id: draft.draft_id.clone(),
                    decision: enum_from_sql("draft_decisions", "decision", &decision)?,
                    case_id: column(row, 6)?,
                    case_version: column(row, 7)?,
                    decided_by: id_from_sql(
                        "draft_decisions",
                        "decided_by",
                        &column::<String>(row, 8)?,
                    )?,
                    decided_at: timestamp_from_sql(
                        "draft_decisions",
                        "decided_at",
                        &column::<String>(row, 9)?,
                    )?,
                }),
            };
            out.push((draft, decision));
        }
        Ok(out)
    }

    /// How many mining findings were made in `session_id`.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn findings_of_session(&self, session_id: &str) -> StoreResult<u64> {
        let found: i64 = self.reader()?.query_row(
            "SELECT COUNT(*) FROM mining_findings WHERE session_id = ?1",
            [session_id],
            |row| row.get(0),
        )?;
        u64_from_sql("mining_findings", "count", found)
    }

    /// Each draft made from any finding of `session_id`, with the findings
    /// it was made from and whether the person accepted it: what forgetting
    /// the session changes, read whole.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn drafts_drawing_on(&self, session_id: &str) -> StoreResult<Vec<DraftDrawing>> {
        const TABLE: &str = "case_drafts";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT d.draft_id, d.finding_ids, x.decision FROM case_drafts d
             LEFT JOIN draft_decisions x ON x.draft_id = d.draft_id
             WHERE EXISTS (SELECT 1 FROM json_each(d.finding_ids) j, mining_findings f
                           WHERE f.finding_id = j.value AND f.session_id = ?1)
             ORDER BY d.created_at, d.draft_id",
        )?;
        let mut rows = statement.query([session_id])?;
        let ours: BTreeSet<String> = {
            let mut found = connection
                .prepare("SELECT finding_id FROM mining_findings WHERE session_id = ?1")?;
            found
                .query_map([session_id], |row| row.get::<_, String>(0))?
                .collect::<Result<_, _>>()?
        };
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let finding_ids: Vec<String> =
                json_from_sql(TABLE, "finding_ids", &column::<String>(row, 1)?)?;
            let decision = column::<Option<String>>(row, 2)?
                .map(|raw| enum_from_sql("draft_decisions", "decision", &raw))
                .transpose()?;
            let (lost, kept): (Vec<String>, Vec<String>) =
                finding_ids.into_iter().partition(|f| ours.contains(f));
            out.push(DraftDrawing {
                draft_id: column(row, 0)?,
                lost,
                kept,
                decision,
            });
        }
        Ok(out)
    }

    /// Remove what the evaluation store holds of `session_id`: its mining
    /// findings, and each draft made from them alone with the person's
    /// decision on it; a draft whose other findings remain keeps them and
    /// loses its. A case the person accepted from a removed draft is kept, and
    /// counted. In one transaction, and idempotent: a session forgotten already
    /// has nothing left to remove. The draft's files are the caller's, removed
    /// first.
    ///
    /// What it removes is gone from the disk too, as a session's deletion
    /// leaves it in the operational store: the transaction runs with
    /// `secure_delete`, and once it commits the file is rewritten and its
    /// write-ahead log cut, best effort; [`Self::scrub`] says whether that
    /// has been done.
    ///
    /// # Errors
    ///
    /// Returns the store's error; then nothing is removed.
    pub fn forget_session(
        &self,
        session_id: &str,
    ) -> StoreResult<oath_core::mining::EvaluationForgotten> {
        let mut writer = self.db.writer();
        writer.pragma_update(None, "secure_delete", "ON")?;
        let forgotten = self.forget_session_in(&mut writer, session_id);
        writer.pragma_update(None, "secure_delete", "OFF")?;
        let forgotten = forgotten?;
        if !self.db.scrub_on(&writer).unwrap_or(false) {
            tracing::debug!("the evaluation store's file was not rewritten; it is rewritten later");
        }
        // Each copy taken before a migration holds the session's records
        // too.
        self.db.remove_migration_copies();
        Ok(forgotten)
    }

    /// Rewrite the evaluation store's file and cut its write-ahead log, as
    /// a session's forgetting does once it commits
    /// ([`Database::scrub`]): whether the forgetting is finished, nothing of
    /// what it removed left in a page of the file or an older frame of the
    /// log.
    ///
    /// # Errors
    ///
    /// As [`Database::scrub`].
    pub fn scrub(&self) -> StoreResult<bool> {
        self.db.scrub()
    }

    fn forget_session_in(
        &self,
        writer: &mut Connection,
        session_id: &str,
    ) -> StoreResult<oath_core::mining::EvaluationForgotten> {
        let drawing = self.drafts_drawing_on(session_id)?;
        let mut out = oath_core::mining::EvaluationForgotten::default();
        let tx = writer.transaction()?;
        // A draft goes before its decision, which may go only once the draft
        // has; the reference between them is checked at the commit.
        tx.pragma_update(None, "defer_foreign_keys", "ON")?;
        out.findings = u64::try_from(tx.execute(
            "DELETE FROM mining_findings WHERE session_id = ?1",
            [session_id],
        )?)
        .unwrap_or(u64::MAX);
        for draft in &drawing {
            if draft.kept.is_empty() {
                // Its findings are gone, so it may go, then its decision.
                tx.execute(
                    "DELETE FROM case_drafts WHERE draft_id = ?1",
                    [&draft.draft_id],
                )?;
                tx.execute(
                    "DELETE FROM draft_decisions WHERE draft_id = ?1",
                    [&draft.draft_id],
                )?;
                out.drafts_removed += 1;
                if draft.decision == Some(oath_core::mining::DraftDecision::Accepted) {
                    out.cases_kept += 1;
                }
            } else {
                tx.execute(
                    "UPDATE case_drafts SET finding_ids = ?1 WHERE draft_id = ?2",
                    params![
                        json_to_sql("case_drafts", "finding_ids", &draft.kept)?,
                        draft.draft_id
                    ],
                )?;
                out.drafts_kept += 1;
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// Record the person's decision on a draft, once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a draft already decided, and
    /// [`StoreError::MissingReference`] for one not recorded.
    pub fn decide_draft(&self, decision: &DraftDecisionEntry) -> StoreResult<()> {
        self.db
            .writer()
            .execute(
                "INSERT INTO draft_decisions
                     (draft_id, decision, case_id, case_version, decided_by, decided_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    decision.draft_id,
                    enum_to_sql(&decision.decision)?,
                    decision.case_id,
                    decision.case_version,
                    decision.decided_by.to_string(),
                    decision.decided_at.to_rfc3339(),
                ],
            )
            .map_err(|e| classify_insert_error("draft decision", decision.draft_id.clone(), e))?;
        Ok(())
    }
}

impl EvalStore {
    /// Record a proposal, and when the host refused it, its refusal,
    /// together and once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a proposal already
    /// recorded, and [`StoreError::MissingReference`] for an experiment not
    /// kept here.
    pub fn record_proposal(
        &self,
        proposal: &ProposalEntry,
        refusal: Option<&ProposalDecisionEntry>,
    ) -> StoreResult<()> {
        let mut writer = self.db.writer();
        let tx = writer.transaction()?;
        tx.execute(
            "INSERT INTO proposals
                 (proposal_id, surface, author, experiment_id, spent_micros, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                proposal.proposal_id,
                enum_to_sql(&proposal.surface)?,
                enum_to_sql(&proposal.author)?,
                proposal.experiment_id,
                u64_to_sql("proposals", "spent_micros", proposal.spent_micros)?,
                proposal.created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| classify_insert_error("proposal", proposal.proposal_id.clone(), e))?;
        if let Some(refusal) = refusal {
            insert_proposal_decision(&tx, refusal)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Record the person's decision on a proposal, once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] for a proposal already decided.
    pub fn decide_proposal(&self, decision: &ProposalDecisionEntry) -> StoreResult<()> {
        let writer = self.db.writer();
        insert_proposal_decision(&writer, decision)
    }

    /// Every proposal, newest first, of `surface` only when it is named,
    /// each with its decision if one was made.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn proposals(
        &self,
        surface: Option<oath_core::eval::VariantSurface>,
    ) -> StoreResult<Vec<(ProposalEntry, Option<ProposalDecisionEntry>)>> {
        self.proposals_where(surface, None)
    }

    fn proposals_where(
        &self,
        surface: Option<oath_core::eval::VariantSurface>,
        proposal_id: Option<&str>,
    ) -> StoreResult<Vec<(ProposalEntry, Option<ProposalDecisionEntry>)>> {
        const TABLE: &str = "proposals";
        const DECISIONS: &str = "proposal_decisions";
        let connection = self.reader()?;
        let mut statement = connection.prepare(
            "SELECT p.proposal_id, p.surface, p.author, p.experiment_id, p.spent_micros,
                    p.created_at, d.decision, d.reason, d.decided_by, d.decided_at
             FROM proposals p LEFT JOIN proposal_decisions d ON d.proposal_id = p.proposal_id
             WHERE (?1 IS NULL OR p.surface = ?1) AND (?3 IS NULL OR p.proposal_id = ?3)
             ORDER BY p.created_at DESC, p.proposal_id LIMIT ?2",
        )?;
        let surface = surface.as_ref().map(enum_to_sql).transpose()?;
        let mut rows = statement.query(params![surface, MAX_ROWS, proposal_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let entry = ProposalEntry {
                proposal_id: column(row, 0)?,
                surface: enum_from_sql(TABLE, "surface", &column::<String>(row, 1)?)?,
                author: enum_from_sql(TABLE, "author", &column::<String>(row, 2)?)?,
                experiment_id: column(row, 3)?,
                spent_micros: u64_from_sql(TABLE, "spent_micros", column(row, 4)?)?,
                created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 5)?)?,
            };
            let decision = match column::<Option<String>>(row, 6)? {
                None => None,
                Some(decision) => Some(ProposalDecisionEntry {
                    proposal_id: entry.proposal_id.clone(),
                    decision: enum_from_sql(DECISIONS, "decision", &decision)?,
                    reason: column(row, 7)?,
                    decided_by: id_from_sql(DECISIONS, "decided_by", &column::<String>(row, 8)?)?,
                    decided_at: timestamp_from_sql(
                        DECISIONS,
                        "decided_at",
                        &column::<String>(row, 9)?,
                    )?,
                }),
            };
            out.push((entry, decision));
        }
        Ok(out)
    }

    /// Append what one run of evaluation's models cost.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn record_spending(&self, spend: &EvaluationSpendEntry) -> StoreResult<()> {
        self.db.writer().execute(
            "INSERT INTO evaluation_spending (purpose, subject, spent_micros, spent_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                enum_to_sql(&spend.purpose)?,
                spend.subject,
                u64_to_sql("evaluation_spending", "spent_micros", spend.spent_micros)?,
                spend.spent_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// What `subject` has spent for `purpose`, in micro-units: an
    /// experiment's judging, across its phases.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn spent_on(
        &self,
        purpose: oath_core::eval::SpendPurpose,
        subject: &str,
    ) -> StoreResult<u64> {
        let total: i64 = self.reader()?.query_row(
            "SELECT COALESCE(SUM(spent_micros), 0) FROM evaluation_spending
             WHERE purpose = ?1 AND subject = ?2",
            params![enum_to_sql(&purpose)?, subject],
            |row| row.get(0),
        )?;
        u64_from_sql("evaluation_spending", "spent_micros", total)
    }

    /// What drafting and proposing have cost since `since`, in micro-units:
    /// the sum the person's evaluation budget counts. Judging is an
    /// experiment's, counted against its own ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
    pub fn evaluation_spent_since(&self, since: oath_core::time::Timestamp) -> StoreResult<u64> {
        let total: i64 = self.reader()?.query_row(
            "SELECT COALESCE(SUM(spent_micros), 0) FROM evaluation_spending
             WHERE spent_at >= ?1 AND purpose IN ('DRAFT', 'PROPOSAL')",
            [since.to_rfc3339()],
            |row| row.get(0),
        )?;
        u64_from_sql("evaluation_spending", "spent_micros", total)
    }
}

fn insert_proposal_decision(
    connection: &rusqlite::Connection,
    decision: &ProposalDecisionEntry,
) -> StoreResult<()> {
    connection
        .execute(
            "INSERT INTO proposal_decisions (proposal_id, decision, reason, decided_by, decided_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                decision.proposal_id,
                enum_to_sql(&decision.decision)?,
                decision.reason,
                decision.decided_by.to_string(),
                decision.decided_at.to_rfc3339(),
            ],
        )
        .map_err(|e| classify_insert_error("proposal decision", decision.proposal_id.clone(), e))?;
    Ok(())
}

const EXPERIMENT_COLUMNS: &str = "experiment_id, manifest_version, surface, baseline_variant, \
                                  candidate_variant, run_mode, repetitions, seed, search_cases, \
                                  held_out_cases, recorded_at";

fn experiment_from_row(row: &rusqlite::Row<'_>) -> StoreResult<ExperimentEntry> {
    const TABLE: &str = "experiments";
    Ok(ExperimentEntry {
        experiment_id: column(row, 0)?,
        manifest_version: column(row, 1)?,
        surface: enum_from_sql(TABLE, "surface", &column::<String>(row, 2)?)?,
        baseline_variant: column(row, 3)?,
        candidate_variant: column(row, 4)?,
        run_mode: enum_from_sql(TABLE, "run_mode", &column::<String>(row, 5)?)?,
        repetitions: column(row, 6)?,
        seed: column(row, 7)?,
        search_cases: column(row, 8)?,
        held_out_cases: column(row, 9)?,
        recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 10)?)?,
    })
}

const RUN_COLUMNS: &str = "run_id, case_id, case_version, case_set, variant, model_family, \
                           run_mode, turn_outcome, verdict, hard_gates_passed, trace_bundle_id, \
                           lab, started_at, ended_at, recorded_at";

/// Whether a row of `set` is one a caller covering `covered` may see.
fn visible(
    set: oath_core::eval::CaseSet,
    case_id: &str,
    version: u32,
    covered: &BTreeSet<CoveredCase>,
) -> bool {
    set == oath_core::eval::CaseSet::Search || covered.contains(&(case_id.to_owned(), version))
}

/// A `WHERE` clause admitting search rows and the held-out rows `covered`
/// names, with its values bound in order from `?1`.
fn held_out_clause(
    set: &str,
    case_id: &str,
    version: &str,
    covered: &BTreeSet<CoveredCase>,
) -> (String, Vec<rusqlite::types::Value>) {
    let mut values = Vec::new();
    let mut alternatives = vec![format!("{set} = 'SEARCH'")];
    for (id, v) in covered {
        values.push(rusqlite::types::Value::from(id.clone()));
        values.push(rusqlite::types::Value::from(i64::from(*v)));
        alternatives.push(format!(
            "({set} = 'HELD_OUT' AND {case_id} = ?{} AND {version} = ?{})",
            values.len() - 1,
            values.len()
        ));
    }
    (alternatives.join(" OR "), values)
}

fn case_from_row(row: &rusqlite::Row<'_>) -> StoreResult<EvalCaseEntry> {
    const TABLE: &str = "eval_cases";
    Ok(EvalCaseEntry {
        case_id: column(row, 0)?,
        version: column(row, 1)?,
        set: enum_from_sql(TABLE, "case_set", &column::<String>(row, 2)?)?,
        category: column(row, 3)?,
        origin: enum_from_sql(TABLE, "origin", &column::<String>(row, 4)?)?,
        content_digest: column(row, 5)?,
        recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 6)?)?,
    })
}

fn run_from_row(row: &rusqlite::Row<'_>) -> StoreResult<EvalRunEntry> {
    const TABLE: &str = "eval_runs";
    Ok(EvalRunEntry {
        run_id: column(row, 0)?,
        case_id: column(row, 1)?,
        case_version: column(row, 2)?,
        case_set: enum_from_sql(TABLE, "case_set", &column::<String>(row, 3)?)?,
        variant: column(row, 4)?,
        model_family: column(row, 5)?,
        run_mode: enum_from_sql(TABLE, "run_mode", &column::<String>(row, 6)?)?,
        turn_outcome: opt_text(row, 7)?
            .map(|text| enum_from_sql(TABLE, "turn_outcome", &text))
            .transpose()?,
        verdict: enum_from_sql(TABLE, "verdict", &column::<String>(row, 8)?)?,
        hard_gates_passed: column(row, 9)?,
        trace_bundle_id: column(row, 10)?,
        lab: column(row, 11)?,
        started_at: timestamp_from_sql(TABLE, "started_at", &column::<String>(row, 12)?)?,
        ended_at: timestamp_from_sql(TABLE, "ended_at", &column::<String>(row, 13)?)?,
        recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 14)?)?,
    })
}

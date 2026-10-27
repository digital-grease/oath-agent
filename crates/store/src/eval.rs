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

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension as _, params, params_from_iter};

use oath_core::eval::{
    EvalCaseEntry, EvalRunEntry, HeldOutAuditEntry, RubricScore, RunComparisonEntry, Verdict,
};

use crate::db::{Database, DatabaseConfig};
use crate::error::{StoreError, StoreResult};
use crate::repository::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_text,
    timestamp_from_sql,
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

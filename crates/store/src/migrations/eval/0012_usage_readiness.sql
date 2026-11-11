-- Three runtime benchmarks of long sessions. `benchmark_results.benchmark`
-- gains `LOOP_ITERATION`, `WRITER_HOLD` and `PROMPT_CACHE`, named and run. The
-- evaluation store checks no metric's name, so the two metrics of approval
-- fatigue need nothing here.
--
-- SQLite changes a column's check only by rebuilding its table, and
-- `benchmark_dimensions` references this one, so it is rebuilt by SQLite's
-- own procedure, with foreign key enforcement off and checked before the
-- migration commits, as 0011 rebuilt it. Its index and its trigger go with
-- it and are made again; every row is kept as it was.

CREATE TABLE benchmark_results_m23 (
    result_id           TEXT    PRIMARY KEY
                            CHECK (result_id LIKE 'benchmark-result\_%' ESCAPE '\'),
    benchmark           TEXT    NOT NULL CHECK (benchmark IN
                            ('EVENT_COMMIT', 'EVENT_FANOUT', 'CONTEXT_COMPILATION', 'RETRIEVAL',
                             'ARTIFACT_PUT_READ', 'DAEMON_COLD_START', 'SESSION_ATTACH',
                             'PYTHON_HOST_CALL', 'SANDBOX_EXEC', 'RESTORE_POINT',
                             'LOOP_ITERATION', 'WRITER_HOLD', 'PROMPT_CACHE')),
    size                TEXT    NOT NULL CHECK (size IN ('SMOKE', 'FULL')),
    commit_id           TEXT    NOT NULL CHECK (length(CAST(commit_id AS BLOB)) BETWEEN 1 AND 128),
    build_profile       TEXT    NOT NULL CHECK (build_profile IN ('DEBUG', 'RELEASE')),
    durability          TEXT    NOT NULL CHECK (durability IN ('FULL', 'NORMAL', 'OFF')),
    fixture_version     INTEGER NOT NULL CHECK (fixture_version >= 1),
    environment_digest  TEXT    NOT NULL CHECK (environment_digest LIKE 'blake3:%'),
    recorded_at         TEXT    NOT NULL
) STRICT;

INSERT INTO benchmark_results_m23 SELECT * FROM benchmark_results;
DROP TABLE benchmark_results;
ALTER TABLE benchmark_results_m23 RENAME TO benchmark_results;

CREATE INDEX benchmark_results_lookup_idx
    ON benchmark_results(benchmark, size, environment_digest, recorded_at);

CREATE TRIGGER benchmark_results_no_update BEFORE UPDATE ON benchmark_results
BEGIN
    SELECT RAISE(ABORT, 'a benchmark result is immutable');
END;

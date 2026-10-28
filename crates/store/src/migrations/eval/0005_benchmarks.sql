-- Runtime benchmark results.
--
-- A result is a file the store names by identity; these rows index it with
-- its environment by digest, so a result is compared only with one from the
-- same environment, and each of its dimensions, since a regression is
-- reported per dimension and never as one number. A person's acceptance of
-- a regression is a row of its own, with the reason, appended and never
-- changed: an accepted regression stays visible, and so does why.

CREATE TABLE benchmark_results (
    result_id           TEXT    PRIMARY KEY
                            CHECK (result_id LIKE 'benchmark-result\_%' ESCAPE '\'),
    benchmark           TEXT    NOT NULL CHECK (benchmark IN
                            ('EVENT_COMMIT', 'EVENT_FANOUT', 'CONTEXT_COMPILATION', 'RETRIEVAL',
                             'ARTIFACT_PUT_READ', 'DAEMON_COLD_START', 'SESSION_ATTACH',
                             'PYTHON_HOST_CALL', 'SANDBOX_EXEC')),
    size                TEXT    NOT NULL CHECK (size IN ('SMOKE', 'FULL')),
    commit_id           TEXT    NOT NULL CHECK (length(CAST(commit_id AS BLOB)) BETWEEN 1 AND 128),
    build_profile       TEXT    NOT NULL CHECK (build_profile IN ('DEBUG', 'RELEASE')),
    durability          TEXT    NOT NULL CHECK (durability IN ('FULL', 'NORMAL', 'OFF')),
    fixture_version     INTEGER NOT NULL CHECK (fixture_version >= 1),
    environment_digest  TEXT    NOT NULL CHECK (environment_digest LIKE 'blake3:%'),
    recorded_at         TEXT    NOT NULL
) STRICT;

CREATE INDEX benchmark_results_lookup_idx
    ON benchmark_results(benchmark, size, environment_digest, recorded_at);

CREATE TABLE benchmark_dimensions (
    result_id  TEXT    NOT NULL REFERENCES benchmark_results(result_id),
    dimension  TEXT    NOT NULL CHECK (length(CAST(dimension AS BLOB)) BETWEEN 1 AND 128),
    unit       TEXT    NOT NULL CHECK (unit IN ('NANOSECONDS', 'PER_SECOND', 'BYTES')),
    samples    INTEGER NOT NULL CHECK (samples >= 1),
    p50        INTEGER NOT NULL CHECK (p50 >= 0),
    p95        INTEGER NOT NULL CHECK (p95 >= p50),
    p99        INTEGER NOT NULL CHECK (p99 >= p95),
    PRIMARY KEY (result_id, dimension)
) STRICT;

CREATE TABLE benchmark_acceptances (
    seq          INTEGER PRIMARY KEY,
    result_id    TEXT    NOT NULL,
    dimension    TEXT    NOT NULL,
    reason       TEXT    NOT NULL CHECK (length(CAST(reason AS BLOB)) BETWEEN 1 AND 4096),
    accepted_by  TEXT    NOT NULL,
    accepted_at  TEXT    NOT NULL,
    FOREIGN KEY (result_id, dimension) REFERENCES benchmark_dimensions(result_id, dimension)
) STRICT;

CREATE TRIGGER benchmark_results_no_update BEFORE UPDATE ON benchmark_results
BEGIN
    SELECT RAISE(ABORT, 'a benchmark result is immutable');
END;
CREATE TRIGGER benchmark_dimensions_no_update BEFORE UPDATE ON benchmark_dimensions
BEGIN
    SELECT RAISE(ABORT, 'a benchmark result is immutable');
END;
CREATE TRIGGER benchmark_acceptances_no_update BEFORE UPDATE ON benchmark_acceptances
BEGIN
    SELECT RAISE(ABORT, 'an acceptance is append-only');
END;
CREATE TRIGGER benchmark_acceptances_no_delete BEFORE DELETE ON benchmark_acceptances
BEGIN
    SELECT RAISE(ABORT, 'an acceptance is append-only');
END;

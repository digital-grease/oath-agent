-- A session's deletion reaches the evaluation store.
--
-- Mining's rows were written once and never changed. They are still written
-- once, and now removed with the history they came from: a deleted session's
-- findings go, and so does each draft made from them alone, with the
-- person's decision on it; a draft whose other findings remain keeps them,
-- and loses only the deleted session's. Each trigger below is the one it
-- replaces, narrowed to admit exactly that and nothing else, so no other
-- update or deletion becomes possible.

-- A draft changes only by losing findings that are gone: its new list is
-- part of its old one, not empty, and every finding it lost is no longer
-- recorded.
DROP TRIGGER case_drafts_no_update;
CREATE TRIGGER case_drafts_no_update BEFORE UPDATE ON case_drafts
WHEN NEW.draft_id IS NOT OLD.draft_id
  OR NEW.query IS NOT OLD.query
  OR NEW.author IS NOT OLD.author
  OR NEW.spent_micros IS NOT OLD.spent_micros
  OR NEW.created_at IS NOT OLD.created_at
  OR json_array_length(NEW.finding_ids) = 0
  OR EXISTS (SELECT 1 FROM json_each(NEW.finding_ids) n
             WHERE n.value NOT IN (SELECT value FROM json_each(OLD.finding_ids)))
  OR EXISTS (SELECT 1 FROM json_each(OLD.finding_ids) o
             WHERE o.value NOT IN (SELECT value FROM json_each(NEW.finding_ids))
               AND o.value IN (SELECT finding_id FROM mining_findings))
BEGIN
    SELECT RAISE(ABORT, 'a draft is immutable but for losing the findings of a deleted session');
END;

-- A draft is removed only once none of the findings it was made from is
-- recorded, and its decision only with it, once it is gone: the decision
-- goes second, in the transaction that removes the draft, whose foreign keys
-- are checked when it commits.
CREATE TRIGGER case_drafts_no_delete BEFORE DELETE ON case_drafts
WHEN EXISTS (SELECT 1 FROM json_each(OLD.finding_ids) f
             WHERE f.value IN (SELECT finding_id FROM mining_findings))
BEGIN
    SELECT RAISE(ABORT, 'a draft is removed only with every finding it was made from');
END;
DROP TRIGGER draft_decisions_no_delete;
CREATE TRIGGER draft_decisions_no_delete BEFORE DELETE ON draft_decisions
WHEN EXISTS (SELECT 1 FROM case_drafts d WHERE d.draft_id = OLD.draft_id)
BEGIN
    SELECT RAISE(ABORT, 'a decision is made once');
END;

-- What forgetting a session reads: its findings.
CREATE INDEX mining_findings_session_idx ON mining_findings(session_id);

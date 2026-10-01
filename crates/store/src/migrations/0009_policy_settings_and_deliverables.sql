-- Policy settings and task deliverables.
--
-- In the ninth round.
--
-- 1. A `PolicyMatcher` names a capability over a resource, or a policy setting
--    with no resource. The `capability` column becomes `subject` and gains a
--    `subject_kind`, so rules are still found by what they speak about, with
--    one index. Every rule written before this column existed was about a
--    capability, so the default is the truth for them. A setting rule stores
--    JSON `null` for its resource; the CHECK holds the two to each other, so a
--    setting rule cannot carry a scope nothing checks, and a capability rule
--    cannot lose the one it needs.
ALTER TABLE policy_rules RENAME COLUMN capability TO subject;
ALTER TABLE policy_rules
    ADD COLUMN subject_kind TEXT NOT NULL DEFAULT 'CAPABILITY'
        CHECK (subject_kind IN ('CAPABILITY', 'SETTING')
               AND (subject_kind = 'SETTING') = (resource_match = 'null'));

-- 2. The artifact holding the structured value that satisfied a task's
--    `result_schema`. Set by `task.state.updated`, after validation.
ALTER TABLE task_state
    ADD COLUMN deliverable_ref TEXT REFERENCES artifacts(id);

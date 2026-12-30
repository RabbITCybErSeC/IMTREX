-- 0004_intercept_judge_and_tracing: trace who decided each approval and the
-- deterministic risk level scored when the approval row was created.
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS decided_by TEXT;
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS risk_level TEXT;

-- Historical model verdicts may carry a case-variant prefix. Reclassify rows
-- that the earlier case-sensitive backfill marked unknown, then normalize the
-- prefix once so later reads and filters agree on "[model]".
UPDATE intercept_pending
   SET decision_source = 'model'
 WHERE rule_id IS NULL
   AND decision_source IN ('', 'unknown')
   AND LOWER(reason) LIKE '[model]%';

UPDATE intercept_pending
   SET reason = '[model]' || SUBSTRING(reason FROM 8)
 WHERE LOWER(SUBSTRING(reason FROM 1 FOR 7)) = '[model]'
   AND SUBSTRING(reason FROM 1 FOR 7) <> '[model]';

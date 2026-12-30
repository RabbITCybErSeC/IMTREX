-- 0014_finding_verification_and_report_state: machine-checked finding
-- verification (S1) and bug-bounty report state. Existing rows default to
-- unverified / POE 0 / report_state none.
ALTER TABLE findings
  ADD COLUMN IF NOT EXISTS poe_level INTEGER NOT NULL DEFAULT 0
    CHECK (poe_level BETWEEN 0 AND 4),
  ADD COLUMN IF NOT EXISTS verification_status TEXT NOT NULL DEFAULT 'unverified'
    CHECK (verification_status IN ('verified','unverified','blocked','not_assessed','false_positive')),
  ADD COLUMN IF NOT EXISTS verification_note TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS counterevidence TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS confidence_rationale TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS report_state TEXT NOT NULL DEFAULT 'none'
    CHECK (report_state IN ('none','submitted','accepted','rejected','duplicate'));

CREATE INDEX IF NOT EXISTS idx_findings_verification_status ON findings(verification_status);
CREATE INDEX IF NOT EXISTS idx_findings_report_state ON findings(report_state);

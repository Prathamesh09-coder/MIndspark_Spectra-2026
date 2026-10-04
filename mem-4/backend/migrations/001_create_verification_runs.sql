CREATE TABLE IF NOT EXISTS verification_runs (
    verification_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    fix_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    status TEXT NOT NULL,
    finding_json TEXT NOT NULL,
    build_result_json TEXT NOT NULL,
    test_result_json TEXT NOT NULL,
    owasp_result_json TEXT NOT NULL,
    before_after_diff_json TEXT NOT NULL,
    regression_result_json TEXT NOT NULL,
    verification_result_json TEXT NOT NULL,
    trust_receipt_json TEXT NOT NULL,
    before_security_state_json TEXT,
    after_security_state_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_verification_runs_project_completed
    ON verification_runs (project_id, completed_at DESC);

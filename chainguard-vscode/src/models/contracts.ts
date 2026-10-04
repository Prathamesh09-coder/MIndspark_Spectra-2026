/**
 * Canonical ChainGuard Contract Types for VS Code Extension.
 * 
 * Sourced directly from authoritative backend contracts:
 * - M1 = scanning + authoritative evidence
 * - M2 = intelligence / findings
 * - M3 = remediation + FixPilot
 * - M4 = verification / attestation / TrustReceipt
 * 
 * Preserves canonical identifiers:
 * - project_id
 * - scan_id
 * - finding_id
 * - vulnerability_id
 * - purl
 * - evidence_ids
 */

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "OK";

export type ReachabilityStatus =
  | "REACHABLE"
  | "UNREACHABLE"
  | "UNKNOWN"
  | "UNAVAILABLE"
  | "PARTIAL";

export interface AttackPathSummary {
  entry_point: string;
  component: string;
  dependency: string;
  vulnerable_package: string;
  steps: string[];
}

export interface BlastRadiusSummary {
  affected_package_count?: number;
  affected_projects?: number;
  affected_packages?: number;
  affected_components?: Array<Record<string, unknown>> | number;
  score?: number;
  confidence?: number;
  description?: string;
}

export interface ChokePointSummary {
  package?: string;
  impact_score?: number;
  affected_dependencies_count?: number;
  affected_dependencies?: string[];
  is_single_point_of_failure?: boolean;
  is_choke_point?: boolean;
  purl?: string;
  evidence_reference?: string;
}

export interface ContextualRiskSummary {
  risk_score?: number;
  score?: number;
  risk_tier?: string;
  tier?: "TIER_1_CRITICAL" | "TIER_2_ELEVATED" | "TIER_3_MODERATE" | "TIER_4_INFORMATIONAL" | string;
  explanation?: string;
  contributing_signals?: Record<string, unknown>;
  contributing_factors?: string[];
  confidence?: "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN" | string;
}

export interface Member2FindingContract {
  finding_id: string;
  vulnerability_id: string;
  project_id: string;
  scan_id: string;
  package_name: string;
  package_version: string;
  ecosystem?: string;
  purl: string;
  severity: SeverityLevel;
  cvss?: number | null;
  cvss_score?: number | null;
  cvss_vector?: string;
  source?: string;
  description?: string;
  recommendation?: string;
  reachability?: ReachabilityStatus;
  reachability_status?: ReachabilityStatus;
  reachability_confidence?: number;
  attack_paths?: AttackPathSummary[];
  blast_radius?: BlastRadiusSummary;
  choke_points?: ChokePointSummary[];
  contextual_risk_score?: number;
  contextual_risk?: ContextualRiskSummary;
  affected_versions?: string[];
  fixed_versions?: string[];
  evidence_ids?: string[];
  dependency_paths?: string[];
  why_it_matters?: string;
  status?: "OPEN" | "RESOLVED" | "IGNORED";
  created_at?: string;
}

export interface EvidenceRecord {
  evidence_id: string;
  source: string;
  project_id: string;
  scan_id: string;
  purl: string;
  vulnerability_id: string;
  package_name: string;
  package_version?: string;
  timestamp: string;
  raw_payload?: Record<string, unknown>;
}

export interface BackendScanResponse {
  scan_id: string;
  project_id: string;
  status: "COMPLETED" | "PARTIAL_SUCCESS" | "FAILED" | "IN_PROGRESS";
  coverage?: "OK" | "PARTIAL" | "UNAVAILABLE" | "SKIPPED_OFFLINE" | "UNKNOWN";
  started_at?: string;
  completed_at?: string;
  findings_count?: number;
  summary?: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
}

export interface ProjectResponse {
  project_id: string;
  name: string;
  source: string;
  ecosystem: string;
  latest_scan_id: string | null;
  latest_scan_time: string | null;
  risk_status: SeverityLevel;
  findings_count: number;
}

// ==========================================
// M3 Remediation Contracts
// ==========================================

export interface RemediationCandidate {
  id?: string;
  candidate_id?: string;
  cve_id: string;
  package_name: string;
  ecosystem?: string;
  current_version: string;
  target_version: string;
  strategy?: string;
  semver_impact?: string;
  breaking_change_risk_score?: number;
  risk_factors?: string[];
  manifest_path?: string;
  finding_addressed?: string;
  evidence_source?: string;
  confidence?: number;
  project_id?: string;
  scan_id?: string;
  finding_id?: string;
  purl?: string;
  evidence_ids?: string[];
}

export interface CandidateGenerationRequest {
  project_path: string;
  project_id?: string;
  findings?: Array<{
    id?: string;
    package?: string;
    version?: string;
    cve_id?: string;
    purl?: string;
    fixed_versions?: string[];
    severity?: string;
    is_transitive?: boolean;
    evidence_ids?: string[];
  }>;
  prefer_patch_only?: boolean;
}

export interface CandidateGenerationResponse {
  project_path: string;
  total_candidates: number;
  candidates: RemediationCandidate[];
}

export interface MinimalFixRequest {
  project_path: string;
  candidates: RemediationCandidate[];
  max_risk_tolerance?: number;
  prioritize_criticals?: boolean;
}

export interface MinimalFixPlan {
  plan_id: string;
  project_id?: string;
  scan_id?: string;
  total_vulnerabilities_addressed: number;
  total_packages_modified?: number;
  overall_breaking_risk_score: number;
  recommended_candidates: RemediationCandidate[];
  shared_dependencies_detected?: string[];
  tradeoff_notes?: string[];
}

export interface PatchPreviewRequest {
  project_path: string;
  candidates: RemediationCandidate[];
}

export interface PatchPreview {
  patch_id: string;
  target_file: string;
  unified_diff: string;
  original_content: string;
  patched_content: string;
  original_hash?: string;
  candidates_applied?: string[];
}

export interface PatchApplyRequest {
  project_path: string;
  candidates: RemediationCandidate[];
  create_backup?: boolean;
  verify_with_dep_scan?: boolean;
  expected_hashes?: Record<string, string>;
  project_id?: string;
}

export interface PatchApplyResult {
  patch_id: string;
  target_file: string;
  backup_file_path?: string | null;
  applied_at?: string;
  verified?: boolean;
  verification_summary?: string;
  status: string;
}

export interface ExplainRequest {
  candidate: RemediationCandidate;
  context_notes?: string;
}

export interface RemediationExplanation {
  candidate_id: string;
  cve_id: string;
  package_name: string;
  summary: string;
  why_this_fix: string;
  potential_breakages?: string[];
  verification_steps?: string[];
  rollback_guidance: string;
  evidence_sources?: string[];
}

// ==========================================
// M4 Verification & TrustReceipt Contracts
// ==========================================

export type VerificationStatus =
  | "VERIFIED_FIXED"
  | "VERIFICATION_FAILED"
  | "FIX_APPLIED_NOT_VERIFIED"
  | "REGRESSION_DETECTED";

export interface VerificationRequest {
  verification_id: string;
  project_id: string;
  fix_id: string;
  target_vulnerability_id: string;
  diff_id: string;
  project_path: string;
  scenario?: "success" | "regression";
}

export interface ExecutionResult {
  status: "PASS" | "FAIL" | "SKIPPED" | "UNAVAILABLE";
  command?: string | null;
  exit_code?: number | null;
  duration_ms?: number | null;
  logs?: string | null;
  stdout?: string | null;
  stderr?: string | null;
  timed_out?: boolean;
}

export interface OWASPRescanResult {
  status: "PASS" | "FAIL" | "ERROR";
  scanner: string;
  tool_version?: string | null;
  vulnerabilities_before: number;
  vulnerabilities_after: number;
  resolved: string[];
  new: string[];
  raw_result?: Record<string, unknown> | null;
}

export interface VerificationConditions {
  patch_applied: boolean;
  build_passed: boolean;
  tests_passed: boolean;
  owasp_rescan_passed: boolean;
  vulnerability_resolved: boolean;
  no_unacceptable_regression: boolean;
}

export interface VerificationResult {
  schema_version: string;
  verification_id: string;
  project_id: string;
  fix_id: string;
  started_at: string;
  completed_at: string;
  patch_applied: boolean;
  build: ExecutionResult;
  tests: ExecutionResult;
  owasp_rescan: OWASPRescanResult;
  before_state_id: string;
  after_state_id: string;
  diff_id: string;
  conditions: VerificationConditions;
  status: VerificationStatus;
}

export interface ReceiptFinding {
  vulnerability_id?: string | null;
  package: string;
  original_version: string;
  fixed_version: string;
  recommended_version?: string | null;
}

export interface TrustReceipt {
  schema_version: string;
  receipt_id: string;
  verification_id: string;
  project_id: string;
  scan_id_before: string;
  scan_id_after: string;
  timestamp: string;
  finding: ReceiptFinding;
  original_risk?: number | null;
  final_risk?: number | null;
  files_changed: string[];
  build_status: string;
  tests_status: string;
  owasp_rescan_status: string;
  vulnerabilities_before: number;
  vulnerabilities_after: number;
  attack_paths_before: number;
  attack_paths_after: number;
  regressions: string[];
  evidence_ids: string[];
  verification_status: string;
}

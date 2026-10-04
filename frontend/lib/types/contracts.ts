/**
 * Authoritative ChainGuard Backend Contracts (M1 -> M2 -> M3 -> M4).
 * 
 * Strict preservation of canonical identifiers:
 * - project_id
 * - scan_id / scan_id_before / scan_id_after
 * - finding_id
 * - vulnerability_id
 * - purl
 * - evidence_ids
 * - verification_id
 */

// ============================================================================
// 1. MEMBER 1: SCANNING & CANONICAL EVIDENCE
// ============================================================================

export type AnalysisStatus =
  | "OK"
  | "PARTIAL"
  | "UNAVAILABLE"
  | "SKIPPED_OFFLINE"
  | "UNKNOWN";

export type ScanLifecycleStatus =
  | "COMPLETED"
  | "PARTIAL_SUCCESS"
  | "FAILED"
  | "IN_PROGRESS";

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

export interface ScanCoverageDetails {
  projectDiscovery: AnalysisStatus;
  dependencyAnalysis: AnalysisStatus;
  vulnerabilityAnalysis: AnalysisStatus;
  lockfileAnalysis?: AnalysisStatus;
  reachabilityAnalysis?: AnalysisStatus;
  items?: Array<{ capability: string; status: AnalysisStatus }>;
}

export interface ScanSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface BackendScanResponse {
  scan_id: string;
  project_id: string;
  status: ScanLifecycleStatus;
  coverage: AnalysisStatus;
  started_at: string;
  completed_at: string;
  findings_count: number;
  coverage_details?: ScanCoverageDetails;
  summary?: ScanSummary;
}

// ============================================================================
// 2. MEMBER 2: INTELLIGENCE & FINDINGS CONTRACT
// ============================================================================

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
  affected_projects: number;
  affected_packages: number;
  affected_components: number;
  score?: number;
  description?: string;
}

export interface ChokePointSummary {
  package: string;
  impact_score: number;
  affected_dependencies_count: number;
  affected_dependencies: string[];
  is_single_point_of_failure: boolean;
  is_choke_point?: boolean;
  purl?: string;
  evidence_reference?: string;
}

export interface ContextualRiskSummary {
  score: number;
  tier: "TIER_1_CRITICAL" | "TIER_2_ELEVATED" | "TIER_3_MODERATE" | "TIER_4_INFORMATIONAL";
  explanation: string;
  contributing_factors: string[];
  confidence: "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
}

export interface Member2FindingContract {
  finding_id: string;
  vulnerability_id: string;
  project_id: string;
  scan_id: string;
  package_name: string;
  package_version: string;
  purl: string;
  severity: SeverityLevel;
  cvss_score?: number | null;
  reachability: ReachabilityStatus;
  attack_paths: AttackPathSummary[];
  blast_radius: BlastRadiusSummary;
  choke_points?: ChokePointSummary[];
  contextual_risk_score?: number;
  contextual_risk?: ContextualRiskSummary;
  fixed_versions: string[];
  evidence_ids: string[];
  why_it_matters?: string;
  status?: "OPEN" | "RESOLVED" | "IGNORED";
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

export interface AIAnalystValidationResult {
  is_valid: boolean;
  validated_claims: string[];
  rejected_claims: string[];
  unknowns: string[];
  evidence_references: string[];
}

export interface StructuredAIResponse {
  question: string;
  answer: string;
  validation_state: "VALIDATED" | "PARTIALLY_VALIDATED" | "NEEDS_VERIFICATION" | "UNSUPPORTED";
  evidence_references: string[];
  unknowns: string[];
  validated_claims_count: number;
  rejected_claims_count: number;
}

// ============================================================================
// 3. MEMBER 3: REMEDIATION & FIXPILOT
// ============================================================================

export type RemediationStrategy =
  | "safe_patch"
  | "minor_upgrade"
  | "major_upgrade"
  | "transitive_override"
  | "workaround"
  | "pin";

export type SemVerImpact = "patch" | "minor" | "major" | "none";

export interface RemediationCandidate {
  id: string;
  cve_id: string;
  package_name: string;
  ecosystem: string;
  current_version: string;
  target_version: string;
  strategy: RemediationStrategy;
  semver_impact: SemVerImpact;
  breaking_change_risk_score: number;
  risk_factors?: string[];
  manifest_path?: string;
  finding_addressed?: string;
  evidence_source?: string;
  confidence?: number;
  fix_details?: Record<string, unknown>;
  project_id: string;
  scan_id: string;
  finding_id: string;
  purl: string;
  evidence_ids: string[];
}

export interface MinimalFixPlan {
  plan_id: string;
  project_id: string;
  scan_id: string;
  total_vulnerabilities_addressed: number;
  total_packages_modified: number;
  overall_breaking_risk_score: number;
  recommended_candidates: RemediationCandidate[];
  shared_dependencies_detected: string[];
  tradeoff_notes: string[];
}

export interface PatchPreview {
  patch_id: string;
  target_file: string;
  unified_diff: string;
  original_content: string;
  patched_content: string;
  original_hash: string;
  candidates_applied: string[];
}

export interface PatchApplyResult {
  patch_id: string;
  target_file: string;
  backup_file_path: string;
  applied_at: string;
  verified: boolean;
  verification_summary: string;
  status: "APPLIED" | "FAILED" | "RESTORED";
}

// ============================================================================
// 4. MEMBER 4: VERIFICATION & TRUST RECEIPTS
// ============================================================================

export type AuthoritativeVerificationStatus =
  | "VERIFIED_FIXED"
  | "FIX_APPLIED_NOT_VERIFIED"
  | "REGRESSION_DETECTED"
  | "VERIFICATION_FAILED"
  | "IN_PROGRESS";

export interface VerificationConditions {
  patch_applied: boolean;
  build_passed: boolean;
  tests_passed: boolean;
  owasp_rescan_passed: boolean;
  vulnerability_resolved: boolean;
  no_unacceptable_regression: boolean;
}

export interface ExecutionResultPayload {
  status: "PASS" | "FAIL" | "TIMEOUT" | "ERROR";
  exit_code: number;
  stdout?: string;
  stderr?: string;
  duration_ms?: number;
}

export interface OWASPRescanResultPayload {
  status: "PASS" | "FAIL" | "ERROR";
  scanner: string;
  vulnerabilities_before: number;
  vulnerabilities_after: number;
  resolved: string[];
  new: string[];
  raw_result?: Record<string, unknown>;
}

export interface SecurityDiffPayload {
  diff_id?: string;
  dependencies?: {
    added: string[];
    removed: string[];
    version_changes: Record<string, { from: string; to: string }>;
  };
  vulnerabilities?: {
    resolved: string[];
    new: string[];
    unchanged: number;
  };
  attack_paths?: {
    added: unknown[];
    removed: unknown[];
  };
  licenses?: {
    new_issues: unknown[];
  };
  risk?: {
    before: number;
    after: number;
    delta: number;
  };
}

export interface RegressionItem {
  regression_type: string;
  message: string;
  severity: string;
  details?: Record<string, unknown>;
}

export interface TrustReceiptFinding {
  vulnerability_id: string;
  package: string;
  original_version: string;
  fixed_version: string;
}

export interface TrustReceipt {
  receipt_id: string;
  verification_id: string;
  project_id: string;
  scan_id_before: string;
  scan_id_after?: string;
  finding: TrustReceiptFinding;
  evidence_ids: string[];
  original_risk_score?: number;
  final_risk_score?: number;
  build_status: string;
  test_status: string;
  owasp_rescan_status: string;
  vulnerabilities_resolved: string[];
  vulnerabilities_new: string[];
  regressions: string[];
  verification_status: AuthoritativeVerificationStatus;
  verified_at?: string;
  evidence_hash?: string;
}

export interface VerificationResult {
  verification_id: string;
  project_id: string;
  fix_id: string;
  target_vulnerability_id: string;
  status: AuthoritativeVerificationStatus;
  conditions: VerificationConditions;
  build: ExecutionResultPayload;
  tests: ExecutionResultPayload;
  owasp_rescan: OWASPRescanResultPayload;
  diff_id?: string;
  duration_ms?: number;
  completed_at?: string;
  trust_receipt?: TrustReceipt;
}

export interface VerificationHistoryRecord {
  verification_id: string;
  timestamp: string;
  project_id: string;
  package_finding: Record<string, unknown>;
  vulnerability_summary: {
    before?: number;
    after?: number;
    resolved: string[];
    new: string[];
  };
  risk_summary?: Record<string, unknown>;
  verification_status: AuthoritativeVerificationStatus;
}

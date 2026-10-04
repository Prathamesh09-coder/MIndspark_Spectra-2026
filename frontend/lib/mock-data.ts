export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "OK";

export type ReachabilityStatus =
  | "REACHABLE"
  | "UNREACHABLE"
  | "UNKNOWN"
  | "UNAVAILABLE"
  | "PARTIAL";

export type FindingStatus = "OPEN" | "RESOLVED" | "IGNORED";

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

export type Project = {
  id: string;
  name: string;
  source: string;
  ecosystem: string;
  latestScanId: string | null;
  latestScanTime: string | null;
  riskStatus: SeverityLevel;
  findingsCount: number;
};

export type AttackPathSummary = {
  entryPoint: string;
  component: string;
  dependency: string;
  vulnerablePackage: string;
  steps: string[];
  explanation?: string;
  confidence?: number;
  hopCount?: number;
};

export type BlastRadiusSummary = {
  affectedProjects: number;
  affectedPackages: number;
  affectedComponents: number;
  description?: string;
};

export type Finding = {
  id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  vulnerabilityId: string;
  package: string;
  version: string;
  reachability: ReachabilityStatus;
  risk: string;
  status: FindingStatus;
  projectId: string;
  projectName?: string;
  scanId?: string;
  evidenceId?: string;
  whyItMatters?: string;
  riskFactors?: string[];
  attackPath?: AttackPathSummary | null;
  blastRadius?: BlastRadiusSummary | null;
  nextAction?: string;
};

export type Evidence = {
  id: string;
  source: string;
  scanId: string;
  projectId: string;
  projectName?: string;
  package: string;
  version?: string;
  vulnerabilityId: string;
  timestamp: string;
};

export type ContextualRisk = {
  score: number;
  tier: "TIER_1_CRITICAL" | "TIER_2_ELEVATED" | "TIER_3_MODERATE" | "TIER_4_INFORMATIONAL";
  explanation: string;
  contributingFactors: string[];
  confidence: "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
};

export type ChokePoint = {
  package: string;
  impactScore: number;
  affectedDependenciesCount: number;
  affectedDependencies: string[];
  isSinglePointOfFailure: boolean;
  evidenceReference?: string;
};

export type JEVVerification = {
  needed: boolean;
  reason: string;
  knownFacts: string[];
  unknowns: string[];
  requiredVerification: string[];
  retrievalDepth?: number;
};

export type AIValidationState =
  | "VALIDATED"
  | "PARTIALLY_VALIDATED"
  | "NEEDS_VERIFICATION"
  | "UNSUPPORTED";

export type AskChainGuardResponse = {
  question: string;
  answer: string;
  validationState: AIValidationState;
  evidenceReferences: string[];
  unknowns: string[];
  validatedClaimsCount: number;
  rejectedClaimsCount: number;
};

export type RemediationStatus =
  | "SUGGESTED"
  | "SELECTED"
  | "APPLIED"
  | "AWAITING_VERIFICATION"
  | "VERIFIED";

export type FixCandidate = {
  id: string;
  title: string;
  fixType: "UPGRADE" | "PIN" | "WORKAROUND" | "PATCH";
  targetPackage: string;
  currentVersion: string;
  suggestedVersion: string;
  riskImpact: string;
  compatibility: "BREAKING_CHANGES_UNLIKELY" | "POSSIBLE_BREAKING_CHANGES" | "FULL_COMPATIBLE";
  isRecommended?: boolean;
};

export type WhatIfAnalysis = {
  currentState: string;
  proposedChange: string;
  expectedSecurityEffect: string;
  potentialImpact: string;
};

export type MinimalFix = {
  package: string;
  fromVersion: string;
  toVersion: string;
  affectedDependencies: string[];
  expectedImprovement: string;
};

export type FixPilotResult = {
  enabled: boolean;
  proposedChange: string;
  filesAffected: string[];
  expectedResult: string;
  verificationRequired: boolean;
};

export type RemediationPlan = {
  id: string;
  findingId: string;
  status: RemediationStatus;
  currentVersion: string;
  suggestedVersion: string;
  fixType: string;
  expectedImpact: string;
  candidates: FixCandidate[];
  whatIf?: WhatIfAnalysis | null;
  minimalFix?: MinimalFix | null;
  fixPilot?: FixPilotResult | null;
};

export type VerificationStageStatus =
  | "PASSED"
  | "FAILED"
  | "RUNNING"
  | "PENDING"
  | "SKIPPED";

export type VerificationStage = {
  id: string;
  name: "Build" | "Tests" | "OWASP Rescan" | "Security Diff";
  status: VerificationStageStatus;
  durationMs?: number;
  logsSnippet?: string;
  details?: string;
};

export type BeforeAfterDiff = {
  vulnerabilitiesBefore: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
  vulnerabilitiesAfter: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
  resolved: string[];
  introduced: string[];
  unchanged: number;
};

export type TrustReceipt = {
  receiptId: string;
  verificationId: string;
  findingId: string;
  status: "VERIFIED" | "FAILED" | "IN_PROGRESS";
  verifiedAt?: string;
  baseScanId: string;
  rescanId: string;
  patchHash: string;
  evidenceIds: string[];
  signature?: string;
  engine: string;
};

export type VerificationResult = {
  id: string;
  findingId: string;
  fixId: string;
  targetPackage: string;
  currentVersion: string;
  targetVersion: string;
  overallStatus: "VERIFIED" | "FAILED" | "IN_PROGRESS";
  stages: VerificationStage[];
  diff: BeforeAfterDiff;
  trustReceipt?: TrustReceipt | null;
  failureReason?: string;
  failedStage?: string;
  startedAt: string;
  completedAt?: string | null;
};

export type SecurityTimelineEventType =
  | "SCAN_DISCOVERY"
  | "RISK_ANALYZED"
  | "REMEDIATION_PROPOSED"
  | "FIX_APPLIED"
  | "VERIFICATION_RUN"
  | "VERIFICATION_RESULT"
  | "STATUS_CHANGED";

export type SecurityTimelineEvent = {
  id: string;
  timestamp: string;
  findingId?: string;
  projectId?: string;
  eventType: SecurityTimelineEventType;
  title: string;
  description: string;
  actor: string;
  status: "INFO" | "SUCCESS" | "WARNING" | "CRITICAL";
  metadata?: Record<string, string | number>;
  evidenceReference?: string;
};

export type FindingDetail = Finding & {
  evidence?: Evidence | null;
  contextualRisk?: ContextualRisk | null;
  chokePoints?: ChokePoint[] | null;
  jevVerification?: JEVVerification | null;
  aiAnalysis?: AskChainGuardResponse | null;
  remediation?: RemediationPlan | null;
  verification?: VerificationResult | null;
  timeline?: SecurityTimelineEvent[] | null;
};

export type ScanCoverageItem = {
  capability: string;
  status: AnalysisStatus;
  explanation?: string;
};

export type ScanCoverage = {
  projectDiscovery: AnalysisStatus;
  dependencyAnalysis: AnalysisStatus;
  vulnerabilityAnalysis: AnalysisStatus;
  lockfileAnalysis: AnalysisStatus;
  reachabilityAnalysis: AnalysisStatus;
  items: ScanCoverageItem[];
};

export type ScanSummary = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
};

export type RawEvidenceMetadata = {
  available: boolean;
  source: string;
  timestamp: string;
  evidenceReference: string;
};

export type ScanComparison = {
  hasPreviousScan: boolean;
  previousScanId?: string;
  previousScanTime?: string;
  previousFindingsCount?: number;
  currentFindingsCount: number;
};

export type Scan = {
  id: string;
  projectId: string;
  projectName?: string;
  startedAt: string;
  completedAt: string | null;
  status: ScanLifecycleStatus;
  coverage: AnalysisStatus;
  findingsCount: number;
  summary?: ScanSummary;
  coverageDetails?: ScanCoverage;
  rawEvidence?: RawEvidenceMetadata | null;
  comparison?: ScanComparison | null;
};

export type ScanDetail = Scan & {
  coverageDetails: ScanCoverage;
  summary: ScanSummary;
  rawEvidence?: RawEvidenceMetadata | null;
  comparison?: ScanComparison | null;
};

export const MOCK_PROJECTS: Project[] = [
  {
    id: "proj-1",
    name: "auth-service",
    source: "github.com/company/auth-service",
    ecosystem: "Node.js",
    latestScanId: "scan-101",
    latestScanTime: "2026-10-03T20:00:00.000Z",
    riskStatus: "CRITICAL",
    findingsCount: 2,
  },
  {
    id: "proj-2",
    name: "payment-gateway",
    source: "github.com/company/payment-gateway",
    ecosystem: "Go",
    latestScanId: "scan-102",
    latestScanTime: "2026-10-02T21:00:00.000Z",
    riskStatus: "MEDIUM",
    findingsCount: 2,
  },
  {
    id: "proj-3",
    name: "frontend-dashboard",
    source: "github.com/company/frontend-dashboard",
    ecosystem: "React",
    latestScanId: "scan-103",
    latestScanTime: "2026-10-01T21:00:00.000Z",
    riskStatus: "OK",
    findingsCount: 0,
  }
];

export const MOCK_EVIDENCE: Evidence[] = [
  {
    id: "evidence:scan-101:cyclonedx:express:CVE-2023-12345",
    source: "owasp-dep-scan / cyclonedx.json",
    scanId: "scan-101",
    projectId: "proj-1",
    projectName: "auth-service",
    package: "express",
    version: "4.17.1",
    vulnerabilityId: "CVE-2023-12345",
    timestamp: "2026-10-03T20:00:00.000Z"
  },
  {
    id: "evidence:scan-101:cyclonedx:jsonwebtoken:CVE-2022-54321",
    source: "owasp-dep-scan / cyclonedx.json",
    scanId: "scan-101",
    projectId: "proj-1",
    projectName: "auth-service",
    package: "jsonwebtoken",
    version: "8.5.1",
    vulnerabilityId: "CVE-2022-54321",
    timestamp: "2026-10-03T20:00:00.000Z"
  },
  {
    id: "evidence:scan-102:cyclonedx:golang.org-x-crypto:CVE-2021-99999",
    source: "owasp-dep-scan / cyclonedx.json",
    scanId: "scan-102",
    projectId: "proj-2",
    projectName: "payment-gateway",
    package: "golang.org/x/crypto",
    version: "v0.0.0-20201216223049-8b5274cf687f",
    vulnerabilityId: "CVE-2021-99999",
    timestamp: "2026-10-02T21:00:00.000Z"
  },
  {
    id: "evidence:scan-102:cyclonedx:urllib3:CVE-2023-45803",
    source: "owasp-dep-scan / cyclonedx.json",
    scanId: "scan-102",
    projectId: "proj-2",
    projectName: "payment-gateway",
    package: "urllib3",
    version: "1.26.17",
    vulnerabilityId: "CVE-2023-45803",
    timestamp: "2026-10-02T21:00:00.000Z"
  }
];

export const MOCK_FINDINGS: Finding[] = [
  {
    id: "find-1",
    severity: "CRITICAL",
    vulnerabilityId: "CVE-2023-12345",
    package: "express",
    version: "4.17.1",
    reachability: "REACHABLE",
    risk: "Directly exploitable via public authentication HTTP route.",
    status: "OPEN",
    projectId: "proj-1",
    projectName: "auth-service",
    scanId: "scan-101",
    evidenceId: "evidence:scan-101:cyclonedx:express:CVE-2023-12345",
    whyItMatters: "The vulnerable route accepts unauthenticated remote requests and parses multipart payloads without boundary verification.",
    riskFactors: [
      "Reachability: Active in public routing table",
      "Exposure: External network accessible",
      "Dependency: Direct runtime dependency",
      "Attack path: Active entry point via POST /api/v1/auth/login",
      "Blast radius: All authentication sessions affected"
    ],
    attackPath: {
      entryPoint: "POST /api/v1/auth/login",
      component: "auth-controller.ts",
      dependency: "body-parser@1.19.0",
      vulnerablePackage: "express@4.17.1",
      steps: [
        "External HTTP Request (POST /api/v1/auth/login)",
        "Application Route Handler (auth-controller.ts)",
        "Direct Dependency (body-parser@1.19.0)",
        "Vulnerable Package (express@4.17.1)"
      ]
    },
    blastRadius: {
      affectedProjects: 2,
      affectedPackages: 5,
      affectedComponents: 3,
      description: "Affects session authentication and token generation services."
    },
    nextAction: "Upgrade express to 4.18.2"
  },
  {
    id: "find-2",
    severity: "HIGH",
    vulnerabilityId: "CVE-2022-54321",
    package: "jsonwebtoken",
    version: "8.5.1",
    reachability: "PARTIAL",
    risk: "Algorithm confusion attack if token validation accepts 'none' algorithm.",
    status: "OPEN",
    projectId: "proj-1",
    projectName: "auth-service",
    scanId: "scan-101",
    evidenceId: "evidence:scan-101:cyclonedx:jsonwebtoken:CVE-2022-54321",
    whyItMatters: "Partial evidence indicates token verification is invoked, but configuration enforces explicit algorithms in primary flows.",
    riskFactors: [
      "Reachability: Partial evidence in auxiliary verification path",
      "Exposure: Authenticated API middleware",
      "Dependency: Direct core library"
    ],
    attackPath: {
      entryPoint: "GET /api/v1/users/me",
      component: "jwt-middleware.ts",
      dependency: "jsonwebtoken@8.5.1",
      vulnerablePackage: "jsonwebtoken@8.5.1",
      steps: [
        "Bearer Token Request (GET /api/v1/users/me)",
        "Middleware (jwt-middleware.ts)",
        "Vulnerable Package (jsonwebtoken@8.5.1)"
      ]
    },
    blastRadius: {
      affectedProjects: 1,
      affectedPackages: 2,
      affectedComponents: 2,
      description: "Scoped to user verification endpoints."
    },
    nextAction: "Update jsonwebtoken to 9.0.0"
  },
  {
    id: "find-3",
    severity: "MEDIUM",
    vulnerabilityId: "CVE-2021-99999",
    package: "golang.org/x/crypto",
    version: "v0.0.0-20201216223049-8b5274cf687f",
    reachability: "UNKNOWN",
    risk: "Theoretical timing side-channel in legacy cipher modes.",
    status: "OPEN",
    projectId: "proj-2",
    projectName: "payment-gateway",
    scanId: "scan-102",
    evidenceId: "evidence:scan-102:cyclonedx:golang.org-x-crypto:CVE-2021-99999",
    whyItMatters: "Reachability could not be established from static dependency manifests without call-graph telemetry.",
    riskFactors: [
      "Reachability: UNKNOWN (Insufficient evidence to prove or disprove execution)",
      "Dependency: Transitive package reference"
    ],
    attackPath: null,
    blastRadius: {
      affectedProjects: 1,
      affectedPackages: 1,
      affectedComponents: 1,
      description: "Limited to legacy encryption helpers."
    }
  },
  {
    id: "find-4",
    severity: "LOW",
    vulnerabilityId: "CVE-2023-45803",
    package: "urllib3",
    version: "1.26.17",
    reachability: "UNAVAILABLE",
    risk: "Cookie leak on redirect across HTTP requests.",
    status: "OPEN",
    projectId: "proj-2",
    projectName: "payment-gateway",
    scanId: "scan-102",
    evidenceId: "evidence:scan-102:cyclonedx:urllib3:CVE-2023-45803",
    whyItMatters: "Reachability analysis is unavailable for this package/scan context due to missing call-graph metadata.",
    riskFactors: [
      "Reachability: UNAVAILABLE (Scan did not provide reachability analysis)",
      "Exposure: Internal webhook client"
    ],
    attackPath: null,
    blastRadius: null
  }
];

export const MOCK_SCANS: Scan[] = [
  {
    id: "scan-101",
    projectId: "proj-1",
    projectName: "auth-service",
    startedAt: new Date(Date.now() - 3660000).toISOString(),
    completedAt: new Date(Date.now() - 3600000).toISOString(),
    status: "COMPLETED",
    coverage: "OK",
    findingsCount: 2,
    summary: {
      critical: 1,
      high: 1,
      medium: 0,
      low: 0,
      total: 2,
    },
    coverageDetails: {
      projectDiscovery: "OK",
      dependencyAnalysis: "OK",
      vulnerabilityAnalysis: "OK",
      lockfileAnalysis: "OK",
      reachabilityAnalysis: "PARTIAL",
      items: [
        { capability: "Project Discovery", status: "OK" },
        { capability: "Dependency Analysis", status: "OK" },
        { capability: "Vulnerability Analysis", status: "OK" },
        { capability: "Lockfile Analysis", status: "OK" },
        {
          capability: "Reachability Analysis",
          status: "PARTIAL",
          explanation: "Analysis completed but reachability coverage is partial across routes."
        }
      ]
    },
    rawEvidence: {
      available: true,
      source: "owasp-dep-scan / cyclonedx.json",
      timestamp: "2026-10-03T20:00:00.000Z",
      evidenceReference: "evidence:scan-101:cyclonedx:express:CVE-2023-12345"
    },
    comparison: {
      hasPreviousScan: true,
      previousScanId: "scan-099",
      previousScanTime: "2026-10-03T18:00:00.000Z",
      previousFindingsCount: 3,
      currentFindingsCount: 2
    }
  },
  {
    id: "scan-102",
    projectId: "proj-2",
    projectName: "payment-gateway",
    startedAt: "2026-10-02T20:45:00.000Z",
    completedAt: "2026-10-02T21:00:00.000Z",
    status: "PARTIAL_SUCCESS",
    coverage: "PARTIAL",
    findingsCount: 2,
    summary: {
      critical: 0,
      high: 0,
      medium: 1,
      low: 1,
      total: 2,
    },
    coverageDetails: {
      projectDiscovery: "OK",
      dependencyAnalysis: "OK",
      vulnerabilityAnalysis: "OK",
      lockfileAnalysis: "UNAVAILABLE",
      reachabilityAnalysis: "UNKNOWN",
      items: [
        { capability: "Project Discovery", status: "OK" },
        { capability: "Dependency Analysis", status: "OK" },
        { capability: "Vulnerability Analysis", status: "OK" },
        {
          capability: "Lockfile Analysis",
          status: "UNAVAILABLE",
          explanation: "Data was not available for this scan context (lockfile missing from build context)."
        },
        {
          capability: "Reachability Analysis",
          status: "UNKNOWN",
          explanation: "There is insufficient evidence to determine reachability results."
        }
      ]
    },
    rawEvidence: {
      available: true,
      source: "owasp-dep-scan / cyclonedx.json",
      timestamp: "2026-10-02T21:00:00.000Z",
      evidenceReference: "evidence:scan-102:cyclonedx:golang.org-x-crypto:CVE-2021-99999"
    },
    comparison: {
      hasPreviousScan: false,
      currentFindingsCount: 2
    }
  },
  {
    id: "scan-103",
    projectId: "proj-3",
    projectName: "frontend-dashboard",
    startedAt: "2026-10-01T20:45:00.000Z",
    completedAt: "2026-10-01T21:00:00.000Z",
    status: "COMPLETED",
    coverage: "OK",
    findingsCount: 0,
    summary: {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      total: 0,
    },
    coverageDetails: {
      projectDiscovery: "OK",
      dependencyAnalysis: "OK",
      vulnerabilityAnalysis: "OK",
      lockfileAnalysis: "OK",
      reachabilityAnalysis: "OK",
      items: [
        { capability: "Project Discovery", status: "OK" },
        { capability: "Dependency Analysis", status: "OK" },
        { capability: "Vulnerability Analysis", status: "OK" },
        { capability: "Lockfile Analysis", status: "OK" },
        { capability: "Reachability Analysis", status: "OK" }
      ]
    },
    rawEvidence: {
      available: true,
      source: "owasp-dep-scan / cyclonedx.json",
      timestamp: "2026-10-01T21:00:00.000Z",
      evidenceReference: "evidence:scan-103:cyclonedx:clean"
    },
    comparison: {
      hasPreviousScan: true,
      previousScanId: "scan-098",
      previousScanTime: "2026-09-30T21:00:00.000Z",
      previousFindingsCount: 0,
      currentFindingsCount: 0
    }
  }
];

export const DashboardStats = {
  critical: 1,
  high: 1,
  medium: 1,
  low: 1,
};

export const MOCK_VERIFICATIONS: VerificationResult[] = [
  {
    id: "verif-1",
    findingId: "find-1",
    fixId: "cand-1",
    targetPackage: "express",
    currentVersion: "4.17.1",
    targetVersion: "4.18.2",
    overallStatus: "VERIFIED",
    startedAt: "2026-10-03T19:30:00.000Z",
    completedAt: "2026-10-03T19:32:15.000Z",
    stages: [
      {
        id: "stg-1",
        name: "Build",
        status: "PASSED",
        durationMs: 18400,
        details: "Clean container build succeeded with 0 compilation errors.",
        logsSnippet: `$ npm ci\nadded 142 packages in 3.4s\n$ npm run build\n> web-app@1.0.0 build\n> tsc && next build\n✓ Compiled successfully in 12.8s\n✓ Linting and checking validity of types passed`
      },
      {
        id: "stg-2",
        name: "Tests",
        status: "PASSED",
        durationMs: 31200,
        details: "All 82 unit and integration test suites passed.",
        logsSnippet: `$ npm test\nPASS test/auth/login.test.ts (24 tests)\nPASS test/api/routes.test.ts (48 tests)\nPASS test/middleware/boundary.test.ts (10 tests)\nTest Suites: 3 passed, 3 total\nTests: 82 passed, 82 total\nSnapshots: 0 total\nTime: 31.2s`
      },
      {
        id: "stg-3",
        name: "OWASP Rescan",
        status: "PASSED",
        durationMs: 45800,
        details: "Containerized OWASP dep-scan completed. CVE-2023-12345 no longer present.",
        logsSnippet: `[dep-scan] Initializing containerized OWASP dep-scan v5.2\n[dep-scan] Generating CycloneDX SBOM from lockfile: /sandbox/package-lock.json\n[dep-scan] Querying vulnerability databases (NVD, OSV, GHSA)\n[dep-scan] Analysis complete. 0 critical vulnerabilities found.\n[dep-scan] Output written to /sandbox/cyclonedx-rescan.json`
      },
      {
        id: "stg-4",
        name: "Security Diff",
        status: "PASSED",
        durationMs: 2100,
        details: "Security diff confirmed clean. 1 vulnerability resolved, 0 introduced.",
        logsSnippet: `[verifier] Comparing scan-101 vs scan-101-rescan-v4\n[verifier] Resolved: CVE-2023-12345 (express@4.17.1 -> 4.18.2)\n[verifier] Introduced: 0 new vulnerabilities\n[verifier] Regressions: 0 detected\n[verifier] Status: CLEAN - All security assertions satisfied.`
      }
    ],
    diff: {
      vulnerabilitiesBefore: {
        critical: 1,
        high: 0,
        medium: 0,
        low: 0,
        total: 1
      },
      vulnerabilitiesAfter: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        total: 0
      },
      resolved: ["CVE-2023-12345 (express@4.17.1 -> 4.18.2)"],
      introduced: [],
      unchanged: 0
    },
    trustReceipt: {
      receiptId: "rcpt_cg_v4_8f192b0c4a71",
      verificationId: "verif-1",
      findingId: "find-1",
      status: "VERIFIED",
      verifiedAt: "2026-10-03T19:32:15.000Z",
      baseScanId: "scan-101",
      rescanId: "scan-101-rescan-v4",
      patchHash: "sha256:d8a1c93b702f542e7bb0e2908f9c123ea6518cb3f1092a875a6c0b99f6b490d1",
      evidenceIds: [
        "evidence:scan-101:cyclonedx:express:CVE-2023-12345",
        "evidence:scan-101-rescan:cyclonedx:express:CLEAN"
      ],
      signature: "ed25519:3e4b78fa910d6c4e0b57fa234bc589d9e210a47f2b1d3e5896a719cbb8450123",
      engine: "ChainGuard Sandbox & Dep-Scan Verifier v1.4"
    }
  },
  {
    id: "verif-2",
    findingId: "find-2",
    fixId: "cand-201",
    targetPackage: "jsonwebtoken",
    currentVersion: "8.5.1",
    targetVersion: "9.0.0",
    overallStatus: "FAILED",
    startedAt: "2026-10-03T18:15:00.000Z",
    completedAt: "2026-10-03T18:16:40.000Z",
    failedStage: "Tests",
    failureReason: "Breaking API change in jsonwebtoken@9.0.0. The synchronous callback signature requires explicit algorithms array; 14 auth test suites failed.",
    stages: [
      {
        id: "stg-201",
        name: "Build",
        status: "PASSED",
        durationMs: 14100,
        details: "TypeScript build and asset compilation succeeded.",
        logsSnippet: `$ npm ci\nadded 118 packages in 2.8s\n$ npm run build\n✓ Compiled successfully in 10.2s`
      },
      {
        id: "stg-202",
        name: "Tests",
        status: "FAILED",
        durationMs: 22000,
        details: "14 test failures detected in auth middleware.",
        logsSnippet: `$ npm test\nFAIL test/middleware/jwt-auth.test.ts\n  ● JWT Middleware › should verify valid bearer token\n    JsonWebTokenError: algorithm parameter is required in jsonwebtoken >= 9.0.0\n      at Object.verify (node_modules/jsonwebtoken/index.js:84:17)\n      at verifyToken (src/middleware/jwt.ts:24:9)\n  Tests: 14 failed, 22 passed, 36 total\n  Snapshots: 0 total\n  Time: 22.0s\n[ERROR] Command failed with exit code 1.`
      },
      {
        id: "stg-203",
        name: "OWASP Rescan",
        status: "SKIPPED",
        details: "Skipped because previous stage 'Tests' failed."
      },
      {
        id: "stg-204",
        name: "Security Diff",
        status: "SKIPPED",
        details: "Skipped because verification pipeline failed."
      }
    ],
    diff: {
      vulnerabilitiesBefore: {
        critical: 0,
        high: 1,
        medium: 0,
        low: 0,
        total: 1
      },
      vulnerabilitiesAfter: {
        critical: 0,
        high: 1,
        medium: 0,
        low: 0,
        total: 1
      },
      resolved: [],
      introduced: [],
      unchanged: 1
    },
    trustReceipt: null
  },
  {
    id: "verif-3",
    findingId: "find-3",
    fixId: "cand-301",
    targetPackage: "golang.org/x/crypto",
    currentVersion: "v0.0.1",
    targetVersion: "v0.17.0",
    overallStatus: "IN_PROGRESS",
    startedAt: "2026-10-03T20:45:00.000Z",
    completedAt: null,
    stages: [
      {
        id: "stg-301",
        name: "Build",
        status: "PASSED",
        durationMs: 11200,
        details: "Go build passed in isolated Alpine container.",
        logsSnippet: `$ go build ./...\n✓ Build succeeded`
      },
      {
        id: "stg-302",
        name: "Tests",
        status: "PASSED",
        durationMs: 19400,
        details: "Go test suites passed (19.4s).",
        logsSnippet: `$ go test ./...\nPASS\nok  payment-gateway/pkg/crypto  19.4s`
      },
      {
        id: "stg-303",
        name: "OWASP Rescan",
        status: "RUNNING",
        details: "OWASP dep-scan running against regenerated go.sum..."
      },
      {
        id: "stg-304",
        name: "Security Diff",
        status: "PENDING",
        details: "Pending completion of rescan stage."
      }
    ],
    diff: {
      vulnerabilitiesBefore: {
        critical: 0,
        high: 0,
        medium: 1,
        low: 0,
        total: 1
      },
      vulnerabilitiesAfter: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        total: 0
      },
      resolved: [],
      introduced: [],
      unchanged: 1
    },
    trustReceipt: null
  }
];

export const MOCK_TIMELINE_EVENTS: SecurityTimelineEvent[] = [
  {
    id: "evt-101",
    timestamp: "2026-10-03T18:00:00.000Z",
    findingId: "find-1",
    projectId: "proj-1",
    eventType: "SCAN_DISCOVERY",
    title: "Vulnerability Discovered via Scan scan-101",
    description: "OWASP dep-scan identified CVE-2023-12345 in express@4.17.1 through CycloneDX SBOM analysis.",
    actor: "Member 1 (OWASP dep-scan)",
    status: "CRITICAL",
    metadata: {
      scanId: "scan-101",
      package: "express@4.17.1",
      cve: "CVE-2023-12345"
    },
    evidenceReference: "evidence:scan-101:cyclonedx:express:CVE-2023-12345"
  },
  {
    id: "evt-102",
    timestamp: "2026-10-03T18:05:00.000Z",
    findingId: "find-1",
    projectId: "proj-1",
    eventType: "RISK_ANALYZED",
    title: "Contextual Risk Evaluated: 9.4 (TIER_1_CRITICAL)",
    description: "Evaluated high exposure via public auth endpoint and confirmed as a single-point-of-failure choke point.",
    actor: "Member 2 (Context Engine)",
    status: "CRITICAL",
    metadata: {
      score: 9.4,
      tier: "TIER_1_CRITICAL",
      reachability: "REACHABLE",
      affectedDownstream: 5
    }
  },
  {
    id: "evt-103",
    timestamp: "2026-10-03T18:15:00.000Z",
    findingId: "find-1",
    projectId: "proj-1",
    eventType: "REMEDIATION_PROPOSED",
    title: "Remediation Candidate Generated (express@4.18.2)",
    description: "FixPilot determined minimal perturbation upgrade to express@4.18.2 with zero breaking changes.",
    actor: "Member 3 (FixPilot Engine)",
    status: "INFO",
    metadata: {
      candidateId: "cand-1",
      targetVersion: "4.18.2",
      compatibility: "FULL_COMPATIBLE"
    }
  },
  {
    id: "evt-104",
    timestamp: "2026-10-03T19:00:00.000Z",
    findingId: "find-1",
    projectId: "proj-1",
    eventType: "FIX_APPLIED",
    title: "Automated Fix Applied to Sandbox Branch",
    description: "Patch applied to package.json and package-lock.json on branch fix/express-4.18.2.",
    actor: "CI/CD Pipeline",
    status: "INFO",
    metadata: {
      branch: "fix/express-4.18.2",
      filesModified: 2
    }
  },
  {
    id: "evt-105",
    timestamp: "2026-10-03T19:30:00.000Z",
    findingId: "find-1",
    projectId: "proj-1",
    eventType: "VERIFICATION_RUN",
    title: "Sandbox Verification Pipeline Started",
    description: "Member 4 initiated isolated sandbox container: Build, Test suite execution, and OWASP dep-scan rescan.",
    actor: "Member 4 (Sandbox Verifier)",
    status: "INFO",
    metadata: {
      verificationId: "verif-1",
      container: "docker.internal/chainguard-sandbox:alpine-node20"
    }
  },
  {
    id: "evt-106",
    timestamp: "2026-10-03T19:32:15.000Z",
    findingId: "find-1",
    projectId: "proj-1",
    eventType: "VERIFICATION_RESULT",
    title: "Verification Passed: Trust Receipt Issued",
    description: "All 4 verification stages passed successfully. Security diff verified 0 regressions. Trust receipt rcpt_cg_v4_8f192b0c4a71 signed.",
    actor: "Member 4 (Attestation Engine)",
    status: "SUCCESS",
    metadata: {
      receiptId: "rcpt_cg_v4_8f192b0c4a71",
      rescanId: "scan-101-rescan-v4",
      patchHash: "sha256:d8a1c93b702f..."
    },
    evidenceReference: "evidence:scan-101-rescan:cyclonedx:express:CLEAN"
  },
  {
    id: "evt-107",
    timestamp: "2026-10-03T19:33:00.000Z",
    findingId: "find-1",
    projectId: "proj-1",
    eventType: "STATUS_CHANGED",
    title: "Finding Transitioned to VERIFIED",
    description: "Authoritative verification confirmation logged in platform audit trail.",
    actor: "ChainGuard State Machine",
    status: "SUCCESS",
    metadata: {
      previousStatus: "AWAITING_VERIFICATION",
      newStatus: "VERIFIED"
    }
  },
  {
    id: "evt-201",
    timestamp: "2026-10-03T18:00:00.000Z",
    findingId: "find-2",
    projectId: "proj-1",
    eventType: "SCAN_DISCOVERY",
    title: "Vulnerability Discovered via Scan scan-101",
    description: "OWASP dep-scan identified CVE-2022-54321 in jsonwebtoken@8.5.1.",
    actor: "Member 1 (OWASP dep-scan)",
    status: "WARNING",
    metadata: {
      scanId: "scan-101",
      package: "jsonwebtoken@8.5.1",
      cve: "CVE-2022-54321"
    }
  },
  {
    id: "evt-202",
    timestamp: "2026-10-03T18:16:40.000Z",
    findingId: "find-2",
    projectId: "proj-1",
    eventType: "VERIFICATION_RESULT",
    title: "Verification Failed: Test Suite Regression",
    description: "Member 4 verification pipeline stopped at 'Tests' stage due to breaking API signatures in jsonwebtoken@9.0.0.",
    actor: "Member 4 (Sandbox Verifier)",
    status: "CRITICAL",
    metadata: {
      failedStage: "Tests",
      failedTests: 14
    }
  }
];


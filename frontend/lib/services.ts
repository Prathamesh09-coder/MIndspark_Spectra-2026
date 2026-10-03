import { 
  MOCK_PROJECTS, 
  MOCK_FINDINGS, 
  MOCK_SCANS, 
  MOCK_EVIDENCE, 
  MOCK_VERIFICATIONS,
  MOCK_TIMELINE_EVENTS,
  DashboardStats,
  Project,
  Finding,
  FindingDetail,
  Scan,
  ScanDetail,
  Evidence,
  ContextualRisk,
  ChokePoint,
  JEVVerification,
  AskChainGuardResponse,
  RemediationPlan,
  VerificationResult,
  SecurityTimelineEvent
} from "./mock-data";

export async function getDashboardStats() {
  return DashboardStats;
}

export async function getProjects(): Promise<Project[]> {
  return MOCK_PROJECTS;
}

export async function getProject(id: string): Promise<Project | null> {
  return MOCK_PROJECTS.find(p => p.id === id) || null;
}

export async function getFindings(projectId?: string): Promise<Finding[]> {
  if (projectId) {
    return MOCK_FINDINGS.filter(f => f.projectId === projectId);
  }
  return MOCK_FINDINGS;
}

export async function getFinding(id: string): Promise<FindingDetail | null> {
  const finding = MOCK_FINDINGS.find(f => f.id === id);
  if (!finding) return null;
  const evidence = finding.evidenceId ? await getFindingEvidence(finding.evidenceId) : null;

  // Member 2 derived intelligence data mapping
  let contextualRisk: ContextualRisk | null = null;
  let chokePoints: ChokePoint[] | null = null;
  let jevVerification: JEVVerification | null = null;
  let aiAnalysis: AskChainGuardResponse | null = null;
  let remediation: RemediationPlan | null = null;

  if (finding.id === "find-1") {
    contextualRisk = {
      score: 9.4,
      tier: "TIER_1_CRITICAL",
      explanation: "Critical runtime exposure via unauthenticated public route. Reachable in primary auth handler with severe blast radius.",
      contributingFactors: [
        "Reachability: REACHABLE (Active in public routing table)",
        "Exposure: External public network accessible (POST /api/v1/auth/login)",
        "Choke point: Single point of failure across 5 downstream packages",
        "Blast radius: 2 projects and 3 core authentication components affected"
      ],
      confidence: "HIGH"
    };

    chokePoints = [
      {
        package: "express@4.17.1",
        impactScore: 9.2,
        affectedDependenciesCount: 5,
        affectedDependencies: ["body-parser", "cookie-parser", "auth-controller", "session-manager", "api-gateway"],
        isSinglePointOfFailure: true,
        evidenceReference: finding.evidenceId
      }
    ];

    jevVerification = {
      needed: true,
      reason: "High blast radius and public entry point require prioritized verification.",
      knownFacts: [
        "Package express@4.17.1 is imported in auth-controller.ts",
        "POST /api/v1/auth/login directly exposes body parser to untrusted input"
      ],
      unknowns: [
        "Whether perimeter WAF or reverse-proxy strips malformed multipart boundary headers"
      ],
      requiredVerification: [
        "Execute regression tests with sanitized multipart payloads",
        "Verify WAF inspection policy in staging"
      ],
      retrievalDepth: 3
    };

    aiAnalysis = {
      question: "Why is this vulnerability risky and what is the attack path?",
      answer: "CVE-2023-12345 allows remote unauthenticated attackers to cause denial-of-service or payload bypass. Authoritative CycloneDX evidence and dependency graph analysis confirm it is directly reachable through the POST /api/v1/auth/login route.",
      validationState: "VALIDATED",
      evidenceReferences: [finding.evidenceId || "evidence:scan-101:cyclonedx:express:CVE-2023-12345"],
      unknowns: [
        "WAF filtering telemetry is not included in static dependency scan"
      ],
      validatedClaimsCount: 3,
      rejectedClaimsCount: 0
    };

    remediation = {
      id: "rem-1",
      findingId: "find-1",
      status: "SUGGESTED",
      currentVersion: "4.17.1",
      suggestedVersion: "4.18.2",
      fixType: "Dependency Upgrade",
      expectedImpact: "Eliminates CVE-2023-12345 denial-of-service vector across multipart payloads without breaking routing APIs.",
      candidates: [
        {
          id: "cand-1",
          title: "Option A: Upgrade to express@4.18.2 (Recommended Minimal)",
          fixType: "UPGRADE",
          targetPackage: "express",
          currentVersion: "4.17.1",
          suggestedVersion: "4.18.2",
          riskImpact: "Lowest regression risk. Fully preserves router method signatures and middleware pipeline.",
          compatibility: "FULL_COMPATIBLE",
          isRecommended: true
        },
        {
          id: "cand-2",
          title: "Option B: Upgrade to express@4.19.2 (Latest Patch)",
          fixType: "UPGRADE",
          targetPackage: "express",
          currentVersion: "4.17.1",
          suggestedVersion: "4.19.2",
          riskImpact: "Includes additional security fixes for transitive query string parsers.",
          compatibility: "BREAKING_CHANGES_UNLIKELY",
          isRecommended: false
        }
      ],
      whatIf: {
        currentState: "express@4.17.1 actively exposed via POST /api/v1/auth/login",
        proposedChange: "Update express dependency from 4.17.1 to 4.18.2 in package.json",
        expectedSecurityEffect: "Removes denial-of-service vulnerability and unhandled boundary parsing exceptions",
        potentialImpact: "0 breaking API changes; 0 transitive dependency collisions in lockfile"
      },
      minimalFix: {
        package: "express",
        fromVersion: "4.17.1",
        toVersion: "4.18.2",
        affectedDependencies: ["express"],
        expectedImprovement: "Resolves CVE-2023-12345 with smallest possible dependency graph perturbation"
      },
      fixPilot: {
        enabled: true,
        proposedChange: "package.json: change '\"express\": \"4.17.1\"' to '\"express\": \"^4.18.2\"'",
        filesAffected: ["package.json", "package-lock.json"],
        expectedResult: "Vulnerability resolved in SBOM upon dependency synchronization",
        verificationRequired: true
      }
    };
  } else if (finding.id === "find-2") {
    contextualRisk = {
      score: 6.8,
      tier: "TIER_2_ELEVATED",
      explanation: "Elevated contextual risk. Partial reachability evidence found in auxiliary token validation flows.",
      contributingFactors: [
        "Reachability: PARTIAL (Identified in jwt-middleware.ts)",
        "Exposure: Authenticated internal API middleware",
        "Dependency: Direct core library"
      ],
      confidence: "MEDIUM"
    };

    chokePoints = null;

    jevVerification = {
      needed: true,
      reason: "Available evidence is insufficient to establish reachability across all token signing paths.",
      knownFacts: [
        "jsonwebtoken is imported in jwt-middleware.ts",
        "Explicit algorithm whitelist configured in primary login flow"
      ],
      unknowns: [
        "Whether auxiliary SSO webhook callback enforces algorithm verification"
      ],
      requiredVerification: [
        "Inspect runtime JWT options in sso-callback.ts"
      ],
      retrievalDepth: 2
    };

    aiAnalysis = {
      question: "Is this vulnerability reachable in production?",
      answer: "Static analysis identified jsonwebtoken in the authentication middleware, but reachability is PARTIAL because explicit algorithm whitelisting is configured in primary login controllers.",
      validationState: "PARTIALLY_VALIDATED",
      evidenceReferences: [finding.evidenceId || "evidence:scan-101:cyclonedx:jsonwebtoken:CVE-2022-54321"],
      unknowns: [
        "Algorithm configuration in third-party SSO callbacks"
      ],
      validatedClaimsCount: 2,
      rejectedClaimsCount: 0
    };

    remediation = {
      id: "rem-2",
      findingId: "find-2",
      status: "SUGGESTED",
      currentVersion: "8.5.1",
      suggestedVersion: "9.0.0",
      fixType: "Major Version Upgrade",
      expectedImpact: "Removes algorithm confusion vulnerability. Requires updating callback signatures in jwt-middleware.ts.",
      candidates: [
        {
          id: "cand-201",
          title: "Option A: Upgrade to jsonwebtoken@9.0.0",
          fixType: "UPGRADE",
          targetPackage: "jsonwebtoken",
          currentVersion: "8.5.1",
          suggestedVersion: "9.0.0",
          riskImpact: "Enforces strict algorithm typing. Requires verifying jwt.verify callback parameters.",
          compatibility: "POSSIBLE_BREAKING_CHANGES",
          isRecommended: true
        }
      ],
      whatIf: {
        currentState: "jsonwebtoken@8.5.1 allows 'none' algorithm if options omitted",
        proposedChange: "Upgrade to jsonwebtoken 9.0.0 with explicit algorithm whitelist",
        expectedSecurityEffect: "Prevents forged unsigned tokens from bypassing authentication",
        potentialImpact: "Synchronous callback signatures in jwt-middleware.ts must be updated"
      },
      minimalFix: {
        package: "jsonwebtoken",
        fromVersion: "8.5.1",
        toVersion: "9.0.0",
        affectedDependencies: ["jsonwebtoken"],
        expectedImprovement: "Eliminates algorithm confusion vulnerability"
      },
      fixPilot: null
    };
  } else if (finding.id === "find-3") {
    // find-3 explicitly has NO contextual risk (tests "Contextual risk is unavailable for this finding")
    contextualRisk = null;
    chokePoints = null;
    remediation = null;

    jevVerification = {
      needed: true,
      reason: "Available evidence is insufficient to establish reachability for this scan.",
      knownFacts: [
        "Package golang.org/x/crypto declared in go.mod"
      ],
      unknowns: [
        "Call graph data is missing from scan context",
        "Whether vulnerable legacy cipher mode is invoked"
      ],
      requiredVerification: [
        "Run call-graph analysis with reachability telemetry"
      ],
      retrievalDepth: 1
    };

    aiAnalysis = null;
  } else {
    // find-4: Minimal data, tests unavailable states
    contextualRisk = null;
    chokePoints = null;
    jevVerification = null;
    aiAnalysis = null;
    remediation = null;
  }

  const verification = MOCK_VERIFICATIONS.find(v => v.findingId === id) || null;
  const timeline = MOCK_TIMELINE_EVENTS.filter(t => t.findingId === id);

  return {
    ...finding,
    evidence,
    contextualRisk,
    chokePoints,
    jevVerification,
    aiAnalysis,
    remediation,
    verification,
    timeline: timeline.length > 0 ? timeline : null,
  };
}

export async function askChainGuard(findingId: string, question: string): Promise<AskChainGuardResponse> {
  const finding = await getFinding(findingId);
  const q = question.toLowerCase();

  if (q.includes("reachable") || q.includes("reachability")) {
    if (finding?.reachability === "REACHABLE") {
      return {
        question,
        answer: `Finding ${finding.vulnerabilityId} in ${finding.package} is confirmed REACHABLE. The application entry point (${finding.attackPath?.entryPoint || "POST /api/v1/auth/login"}) imports and routes requests to the vulnerable component.`,
        validationState: "VALIDATED",
        evidenceReferences: finding.evidenceId ? [finding.evidenceId] : [],
        unknowns: ["Production dynamic traffic volume is unknown from static analysis."],
        validatedClaimsCount: 2,
        rejectedClaimsCount: 0
      };
    } else if (finding?.reachability === "PARTIAL") {
      return {
        question,
        answer: `Reachability for ${finding.vulnerabilityId} is PARTIAL. Package is invoked in auxiliary middleware, but primary controllers configure explicit algorithm restrictions.`,
        validationState: "PARTIALLY_VALIDATED",
        evidenceReferences: finding.evidenceId ? [finding.evidenceId] : [],
        unknowns: ["Exact runtime configuration options for auxiliary handlers."],
        validatedClaimsCount: 1,
        rejectedClaimsCount: 0
      };
    } else {
      return {
        question,
        answer: `Reachability is UNKNOWN for ${finding?.vulnerabilityId || findingId}. The scan did not establish sufficient call-graph evidence to determine whether execution can reach the vulnerable package.`,
        validationState: "VALIDATED",
        evidenceReferences: finding?.evidenceId ? [finding.evidenceId] : [],
        unknowns: ["Call-graph telemetry unavailable in this scan artifact."],
        validatedClaimsCount: 1,
        rejectedClaimsCount: 0
      };
    }
  }

  if (q.includes("evidence") || q.includes("support") || q.includes("why")) {
    return {
      question,
      answer: `This finding is grounded in authoritative CycloneDX SBOM evidence (ID: ${finding?.evidenceId || "evidence:authoritative"}). Base severity is ${finding?.severity}, while Member 2 contextual risk factors in reachability, blast radius, and choke-point centrality.`,
      validationState: "VALIDATED",
      evidenceReferences: finding?.evidenceId ? [finding.evidenceId] : [],
      unknowns: ["No dynamic runtime exploit telemetry captured during scan."],
      validatedClaimsCount: 2,
      rejectedClaimsCount: 0
    };
  }

  if (q.includes("attack path") || q.includes("path")) {
    if (finding?.attackPath) {
      return {
        question,
        answer: `Attack path traces from entry point ${finding.attackPath.entryPoint} through ${finding.attackPath.component} to vulnerable package ${finding.attackPath.vulnerablePackage}.`,
        validationState: "VALIDATED",
        evidenceReferences: finding.evidenceId ? [finding.evidenceId] : [],
        unknowns: ["Perimeter firewall and WAF inspection rules are outside scan context."],
        validatedClaimsCount: 2,
        rejectedClaimsCount: 0
      };
    } else {
      return {
        question,
        answer: "No attack path could be determined from the available dependency evidence. Absence of an attack path does not constitute proof of safety.",
        validationState: "VALIDATED",
        evidenceReferences: finding?.evidenceId ? [finding.evidenceId] : [],
        unknowns: ["Graph reachability was not determined."],
        validatedClaimsCount: 1,
        rejectedClaimsCount: 0
      };
    }
  }

  if (q.includes("blast radius") || q.includes("affected") || q.includes("components")) {
    if (finding?.blastRadius) {
      return {
        question,
        answer: `Blast radius impacts ${finding.blastRadius.affectedProjects} projects, ${finding.blastRadius.affectedPackages} packages, and ${finding.blastRadius.affectedComponents} components. ${finding.blastRadius.description || ""}`,
        validationState: "VALIDATED",
        evidenceReferences: finding.evidenceId ? [finding.evidenceId] : [],
        unknowns: ["Downstream consumer service deployments are not indexed in this project."],
        validatedClaimsCount: 2,
        rejectedClaimsCount: 0
      };
    }
  }

  // Default general answer
  return {
    question,
    answer: `Security analysis for ${finding?.vulnerabilityId || findingId}: Base severity is ${finding?.severity}. Contextual risk is evaluated based on authoritative scan evidence and reachability.`,
    validationState: "VALIDATED",
    evidenceReferences: finding?.evidenceId ? [finding.evidenceId] : [],
    unknowns: ["External threat actor telemetry is not tracked by static scan."],
    validatedClaimsCount: 1,
    rejectedClaimsCount: 0
  };
}

export async function getFindingEvidence(evidenceIdOrFindingId: string): Promise<Evidence | null> {
  const directEvidence = MOCK_EVIDENCE.find(e => e.id === evidenceIdOrFindingId);
  if (directEvidence) return directEvidence;

  const finding = MOCK_FINDINGS.find(f => f.id === evidenceIdOrFindingId);
  if (finding && finding.evidenceId) {
    return MOCK_EVIDENCE.find(e => e.id === finding.evidenceId) || null;
  }
  return null;
}

export async function getScans(projectId?: string): Promise<Scan[]> {
  if (projectId) {
    return MOCK_SCANS.filter(s => s.projectId === projectId);
  }
  return MOCK_SCANS;
}

export async function getScan(id: string): Promise<ScanDetail | null> {
  const scan = MOCK_SCANS.find(s => s.id === id);
  if (!scan) return null;

  const project = await getProject(scan.projectId);

  return {
    ...scan,
    projectName: project?.name || scan.projectId,
    coverageDetails: scan.coverageDetails || {
      projectDiscovery: "OK",
      dependencyAnalysis: "OK",
      vulnerabilityAnalysis: "OK",
      lockfileAnalysis: "UNKNOWN",
      reachabilityAnalysis: "UNKNOWN",
      items: [
        { capability: "Project Discovery", status: "OK" },
        { capability: "Dependency Analysis", status: "OK" },
        { capability: "Vulnerability Analysis", status: "OK" }
      ]
    },
    summary: scan.summary || {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      total: scan.findingsCount
    },
    rawEvidence: scan.rawEvidence || null,
    comparison: scan.comparison || null
  };
}

export async function getScanFindings(scanId: string): Promise<Finding[]> {
  const scan = MOCK_SCANS.find(s => s.id === scanId);
  if (!scan) return [];
  return MOCK_FINDINGS.filter(f => f.scanId === scanId || f.projectId === scan.projectId);
}

export async function getEvidence(id: string): Promise<Evidence | null> {
  return getFindingEvidence(id);
}

export async function getVerifications(): Promise<VerificationResult[]> {
  return MOCK_VERIFICATIONS;
}

export async function getVerification(idOrFindingId: string): Promise<VerificationResult | null> {
  return MOCK_VERIFICATIONS.find(v => v.id === idOrFindingId || v.findingId === idOrFindingId) || null;
}

export async function getSecurityTimeline(findingId?: string, projectId?: string): Promise<SecurityTimelineEvent[]> {
  let events = MOCK_TIMELINE_EVENTS;
  if (findingId) {
    events = events.filter(e => e.findingId === findingId);
  }
  if (projectId) {
    events = events.filter(e => e.projectId === projectId);
  }
  return events;
}

/**
 * ChainGuard Unified Typed API Client.
 * 
 * Provides resilient, typed HTTP communication with backend microservices:
 * - Member 1 / Member 2 (Intelligence, Scanning, Evidence, Graph, RAG)
 * - Member 3 (Remediation, Solver, FixPilot)
 * - Member 4 (Verification, Diffs, History, Trust Receipts)
 */

import {
  BackendScanResponse,
  EvidenceRecord,
  Member2FindingContract,
  ProjectResponse,
  RemediationCandidate,
  MinimalFixPlan,
  PatchPreview,
  PatchApplyResult,
  StructuredAIResponse,
  TrustReceipt,
  VerificationHistoryRecord,
  VerificationResult,
} from "./types/contracts";

export class ApiError extends Error {
  public status: number;
  public data?: unknown;

  constructor(message: string, status: number, data?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

interface RequestOptions extends RequestInit {
  timeoutMs?: number;
  params?: Record<string, string | number | boolean | undefined | null>;
}

// Configurable base URLs with sensible local defaults
const M1_BASE_URL = (process.env.NEXT_PUBLIC_M1_API_URL || "http://localhost:8000").replace(/\/+$/, "");
const M2_BASE_URL = (process.env.NEXT_PUBLIC_M2_API_URL || "http://localhost:8000").replace(/\/+$/, "");
const M3_BASE_URL = (process.env.NEXT_PUBLIC_M3_API_URL || "http://localhost:8001").replace(/\/+$/, "");
const M4_BASE_URL = (process.env.NEXT_PUBLIC_M4_API_URL || "http://localhost:8002").replace(/\/+$/, "");

async function fetchWithTimeout(
  url: string,
  options: RequestOptions = {}
): Promise<Response> {
  const { timeoutMs = 15000, params, ...fetchOptions } = options;

  let requestUrl = url;
  if (params) {
    const searchParams = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null) {
        searchParams.append(key, String(value));
      }
    }
    const queryString = searchParams.toString();
    if (queryString) {
      requestUrl += (requestUrl.includes("?") ? "&" : "?") + queryString;
    }
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(requestUrl, {
      ...fetchOptions,
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        ...fetchOptions.headers,
      },
    });
    return response;
  } catch (err: unknown) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new ApiError(`Request timed out after ${timeoutMs}ms for ${requestUrl}`, 408);
    }
    throw new ApiError(
      `Network connection failed to ${requestUrl}: ${err instanceof Error ? err.message : String(err)}`,
      0
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let errorDetail = `HTTP ${response.status} ${response.statusText}`;
    let errorData: unknown = null;
    try {
      errorData = await response.json();
      if (errorData && typeof errorData === "object") {
        const d = errorData as Record<string, unknown>;
        errorDetail = (d.detail as string) || (d.message as string) || errorDetail;
      }
    } catch {
      // Body not JSON
    }
    throw new ApiError(errorDetail, response.status, errorData);
  }

  // If 204 No Content
  if (response.status === 204) {
    return {} as T;
  }

  return (await response.json()) as T;
}

// ============================================================================
// TYPED API SERVICE CLIENT
// ============================================================================

export const apiClient = {
  // Member 1 & 2: Projects & Ingestion
  projects: {
    async list(): Promise<ProjectResponse[]> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/projects`);
      return handleResponse<ProjectResponse[]>(res);
    },
    async get(projectId: string): Promise<ProjectResponse> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}`);
      return handleResponse<ProjectResponse>(res);
    },
    async getRiskContext(projectId: string): Promise<Record<string, unknown>> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/risk-context`);
      return handleResponse<Record<string, unknown>>(res);
    },
    async getGraph(projectId: string): Promise<Record<string, unknown>> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/graph`);
      return handleResponse<Record<string, unknown>>(res);
    },
    async getChokePoints(projectId: string): Promise<Record<string, unknown>[]> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/choke-points`);
      return handleResponse<Record<string, unknown>[]>(res);
    },
    async create(payload: { name: string; source_path?: string }): Promise<ProjectResponse> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/projects`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      return handleResponse<ProjectResponse>(res);
    },
    async upload(name: string, files: File[]): Promise<ProjectResponse> {
      const formData = new FormData();
      formData.append("name", name);
      for (const file of files) {
        const filename = (file as any).webkitRelativePath || file.name;
        formData.append("files", file, filename);
      }
      const res = await fetch(`${M2_BASE_URL}/api/v1/projects/upload`, {
        method: "POST",
        body: formData,
      });
      return handleResponse<ProjectResponse>(res);
    },
    async downloadAuditPdf(projectId: string): Promise<Blob> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/report/pdf`);
      if (!res.ok) {
        throw new Error(`Failed to generate audit report PDF: ${res.statusText}`);
      }
      return res.blob();
    },
  },

  // Member 1 & 2: Scans
  scans: {
    async list(projectId?: string): Promise<BackendScanResponse[]> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/scans`, {
        params: { project_id: projectId },
      });
      return handleResponse<BackendScanResponse[]>(res);
    },
    async get(scanId: string, projectId = "default"): Promise<BackendScanResponse> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/scans/${encodeURIComponent(scanId)}`, {
        params: { project_id: projectId },
      });
      return handleResponse<BackendScanResponse>(res);
    },
    async getFindings(scanId: string, projectId = "default"): Promise<Member2FindingContract[]> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/scans/${encodeURIComponent(scanId)}/findings`,
        { params: { project_id: projectId } }
      );
      return handleResponse<Member2FindingContract[]>(res);
    },
    async getEvidence(scanId: string, projectId = "default"): Promise<EvidenceRecord[]> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/scans/${encodeURIComponent(scanId)}/evidence`,
        { params: { project_id: projectId } }
      );
      return handleResponse<EvidenceRecord[]>(res);
    },
    async triggerScan(projectId: string, projectPath: string): Promise<{ scan_id: string; status: string }> {
      const res = await fetchWithTimeout(`${M1_BASE_URL}/api/v1/scans/trigger`, {
        method: "POST",
        body: JSON.stringify({ project_id: projectId, project_path: projectPath }),
        timeoutMs: 60000,
      });
      return handleResponse<{ scan_id: string; status: string }>(res);
    },
  },

  // Member 2: Findings & Intelligence
  findings: {
    async list(projectId = "default"): Promise<Member2FindingContract[]> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/findings`, {
        params: { project_id: projectId },
      });
      return handleResponse<Member2FindingContract[]>(res);
    },
    async get(findingId: string, projectId = "default"): Promise<Member2FindingContract> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/findings/${encodeURIComponent(findingId)}`,
        { params: { project_id: projectId } }
      );
      return handleResponse<Member2FindingContract>(res);
    },
    async getAttackPaths(findingId: string, projectId = "default"): Promise<Record<string, unknown>[]> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/findings/${encodeURIComponent(findingId)}/attack-paths`,
        { params: { project_id: projectId } }
      );
      return handleResponse<Record<string, unknown>[]>(res);
    },
    async getBlastRadius(findingId: string, projectId = "default"): Promise<Record<string, unknown>> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/findings/${encodeURIComponent(findingId)}/blast-radius`,
        { params: { project_id: projectId } }
      );
      return handleResponse<Record<string, unknown>>(res);
    },
    async getChokePoints(findingId: string, projectId = "default"): Promise<Record<string, unknown>> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/findings/${encodeURIComponent(findingId)}/choke-points`,
        { params: { project_id: projectId } }
      );
      return handleResponse<Record<string, unknown>>(res);
    },
    async getRisk(findingId: string, projectId = "default"): Promise<Record<string, unknown>> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/findings/${encodeURIComponent(findingId)}/risk`,
        { params: { project_id: projectId } }
      );
      return handleResponse<Record<string, unknown>>(res);
    },
    async getEvidence(findingId: string, projectId = "default"): Promise<EvidenceRecord[]> {
      const res = await fetchWithTimeout(
        `${M2_BASE_URL}/api/v1/findings/${encodeURIComponent(findingId)}/evidence`,
        { params: { project_id: projectId } }
      );
      return handleResponse<EvidenceRecord[]>(res);
    },
  },

  // Member 2: Vectorless RAG AI Security Analyst
  ai: {
    async analyze(findingId: string, projectId = "default"): Promise<Record<string, unknown>> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/ai/analyze`, {
        method: "POST",
        params: { finding_id: findingId, project_id: projectId },
      });
      return handleResponse<Record<string, unknown>>(res);
    },
    async ask(findingId: string, question: string, projectId = "default"): Promise<StructuredAIResponse> {
      const res = await fetchWithTimeout(`${M2_BASE_URL}/api/v1/ai/ask`, {
        method: "POST",
        body: JSON.stringify({
          finding_id: findingId,
          question,
          project_id: projectId,
        }),
      });
      return handleResponse<StructuredAIResponse>(res);
    },
  },

  // Member 3: Remediation & FixPilot
  remediation: {
    async generateCandidates(payload: {
      project_path: string;
      project_id?: string;
      findings?: Record<string, unknown>[];
      prefer_patch_only?: boolean;
    }): Promise<{ project_path: string; total_candidates: number; candidates: RemediationCandidate[] }> {
      const res = await fetchWithTimeout(`${M3_BASE_URL}/api/v1/remediation/candidates`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      return handleResponse<{ project_path: string; total_candidates: number; candidates: RemediationCandidate[] }>(res);
    },
    async computeMinimalFix(payload: {
      candidates: RemediationCandidate[];
      max_risk_tolerance?: number;
      prioritize_criticals?: boolean;
    }): Promise<MinimalFixPlan> {
      const res = await fetchWithTimeout(`${M3_BASE_URL}/api/v1/remediation/minimal-fix`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      return handleResponse<MinimalFixPlan>(res);
    },
    async previewPatch(payload: {
      project_path: string;
      candidates: RemediationCandidate[];
    }): Promise<PatchPreview[]> {
      const res = await fetchWithTimeout(`${M3_BASE_URL}/api/v1/fixpilot/preview`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      return handleResponse<PatchPreview[]>(res);
    },
    async applyPatch(payload: {
      project_path: string;
      candidates: RemediationCandidate[];
      create_backup?: boolean;
      verify_with_dep_scan?: boolean;
      expected_hashes?: Record<string, string>;
      project_id?: string;
    }): Promise<PatchApplyResult[]> {
      const res = await fetchWithTimeout(`${M3_BASE_URL}/api/v1/fixpilot/apply`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      return handleResponse<PatchApplyResult[]>(res);
    },
  },

  // Member 4: Verification, Trust Receipts & History
  verification: {
    async run(payload: {
      project_path: string;
      project_id: string;
      fix_id: string;
      target_vulnerability_id: string;
      scenario?: string;
      verification_id?: string;
      diff_id?: string;
    }): Promise<VerificationResult> {
      const res = await fetchWithTimeout(`${M4_BASE_URL}/api/verification/run`, {
        method: "POST",
        body: JSON.stringify(payload),
        timeoutMs: 45000,
      });
      return handleResponse<VerificationResult>(res);
    },
    async get(verificationId: string): Promise<VerificationResult> {
      const res = await fetchWithTimeout(
        `${M4_BASE_URL}/api/verification/${encodeURIComponent(verificationId)}`
      );
      return handleResponse<VerificationResult>(res);
    },
    async getReceipt(verificationId: string): Promise<TrustReceipt> {
      const res = await fetchWithTimeout(
        `${M4_BASE_URL}/api/receipts/${encodeURIComponent(verificationId)}`
      );
      return handleResponse<TrustReceipt>(res);
    },
    async listHistory(): Promise<VerificationHistoryRecord[]> {
      const res = await fetchWithTimeout(`${M4_BASE_URL}/api/history`);
      return handleResponse<VerificationHistoryRecord[]>(res);
    },
    async getHistoryRecord(verificationId: string): Promise<Record<string, unknown>> {
      const res = await fetchWithTimeout(
        `${M4_BASE_URL}/api/history/${encodeURIComponent(verificationId)}`
      );
      return handleResponse<Record<string, unknown>>(res);
    },
  },
};

import { getSettings } from "../config/settings.js";
import { request } from "./client.js";
import {
  CandidateGenerationRequest,
  CandidateGenerationResponse,
  MinimalFixRequest,
  MinimalFixPlan,
  PatchPreviewRequest,
  PatchPreview,
  PatchApplyRequest,
  PatchApplyResult,
  ExplainRequest,
  RemediationExplanation,
} from "../models/contracts.js";

export class Member3ApiClient {
  private get baseUrl(): string {
    return getSettings().m3Url;
  }

  /**
   * Generate remediation fix candidates for findings in project workspace.
   */
  async generateCandidates(payload: CandidateGenerationRequest): Promise<CandidateGenerationResponse> {
    return request<CandidateGenerationResponse>(this.baseUrl, "/api/v1/remediation/candidates", {
      method: "POST",
      body: payload,
    });
  }

  /**
   * Compute minimal-fix set minimizing breaking changes.
   */
  async computeMinimalFix(payload: MinimalFixRequest): Promise<MinimalFixPlan> {
    return request<MinimalFixPlan>(this.baseUrl, "/api/v1/remediation/minimal-fix", {
      method: "POST",
      body: payload,
    });
  }

  /**
   * Generate unified diff preview for candidate fixes without modifying disk.
   */
  async previewPatch(payload: PatchPreviewRequest): Promise<PatchPreview[]> {
    return request<PatchPreview[]>(this.baseUrl, "/api/v1/fixpilot/preview", {
      method: "POST",
      body: payload,
    });
  }

  /**
   * Safely apply candidate fixes to project with automated backup.
   */
  async applyPatch(payload: PatchApplyRequest): Promise<PatchApplyResult[]> {
    return request<PatchApplyResult[]>(this.baseUrl, "/api/v1/fixpilot/apply", {
      method: "POST",
      body: payload,
    });
  }

  /**
   * Produce structured, evidence-grounded explanation and verification instructions.
   */
  async explainCandidate(payload: ExplainRequest): Promise<RemediationExplanation> {
    return request<RemediationExplanation>(this.baseUrl, "/api/v1/remediation/explain", {
      method: "POST",
      body: payload,
    });
  }
}

export const m3Api = new Member3ApiClient();

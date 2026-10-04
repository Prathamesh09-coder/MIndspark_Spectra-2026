import { getSettings } from "../config/settings";
import { request } from "./client";
import {
  Member2FindingContract,
  AttackPathSummary,
  BlastRadiusSummary,
  ChokePointSummary,
  ContextualRiskSummary,
  EvidenceRecord,
  ProjectResponse,
} from "../models/contracts";

export class Member2ApiClient {
  private get baseUrl(): string {
    return getSettings().m2Url;
  }

  /**
   * List all findings for a given scan and project from Member 2.
   */
  async getScanFindings(scanId: string, projectId: string): Promise<Member2FindingContract[]> {
    return request<Member2FindingContract[]>(this.baseUrl, `/api/v1/scans/${encodeURIComponent(scanId)}/findings`, {
      params: { project_id: projectId },
    });
  }

  /**
   * List all findings for a given project.
   */
  async listFindings(projectId: string, scanId?: string): Promise<Member2FindingContract[]> {
    if (scanId) {
      return this.getScanFindings(scanId, projectId);
    }
    return request<Member2FindingContract[]>(this.baseUrl, `/api/v1/scans/${encodeURIComponent(projectId)}/findings`, {
      params: { project_id: projectId },
    }).catch(() => []);
  }

  /**
   * Retrieve a specific finding.
   */
  async getFinding(findingId: string, projectId: string): Promise<Member2FindingContract> {
    return request<Member2FindingContract>(this.baseUrl, `/api/v1/findings/${encodeURIComponent(findingId)}`, {
      params: { project_id: projectId },
    });
  }

  /**
   * Retrieve deterministic attack paths for a finding.
   */
  async getAttackPaths(findingId: string, projectId: string): Promise<AttackPathSummary[]> {
    return request<AttackPathSummary[]>(this.baseUrl, `/api/v1/findings/${encodeURIComponent(findingId)}/attack-paths`, {
      params: { project_id: projectId },
    });
  }

  /**
   * Retrieve blast radius calculations for a finding.
   */
  async getBlastRadius(findingId: string, projectId: string): Promise<BlastRadiusSummary> {
    return request<BlastRadiusSummary>(this.baseUrl, `/api/v1/findings/${encodeURIComponent(findingId)}/blast-radius`, {
      params: { project_id: projectId },
    });
  }

  /**
   * Retrieve choke point information for a finding.
   */
  async getChokePoints(findingId: string, projectId: string): Promise<ChokePointSummary> {
    return request<ChokePointSummary>(this.baseUrl, `/api/v1/findings/${encodeURIComponent(findingId)}/choke-points`, {
      params: { project_id: projectId },
    });
  }

  /**
   * Retrieve contextual risk scoring for a finding.
   */
  async getContextualRisk(findingId: string, projectId: string): Promise<ContextualRiskSummary> {
    return request<ContextualRiskSummary>(this.baseUrl, `/api/v1/findings/${encodeURIComponent(findingId)}/risk`, {
      params: { project_id: projectId },
    });
  }

  /**
   * Retrieve underlying canonical evidence records for a finding.
   */
  async getEvidence(findingId: string, projectId: string): Promise<EvidenceRecord[]> {
    return request<EvidenceRecord[]>(this.baseUrl, `/api/v1/findings/${encodeURIComponent(findingId)}/evidence`, {
      params: { project_id: projectId },
    });
  }

  /**
   * Retrieve project risk context and summary.
   */
  async getProjectRiskContext(projectId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(this.baseUrl, `/api/v1/projects/${encodeURIComponent(projectId)}/risk-context`);
  }

  /**
   * Ask ChainGuard Vectorless RAG AI analyst a security reasoning question.
   */
  async askAnalyst(findingId: string, question: string, projectId: string): Promise<{
    question: string;
    answer: string;
    validation_state: string;
    evidence_references: string[];
    unknowns: string[];
  }> {
    return request(this.baseUrl, "/api/v1/ai/ask", {
      method: "POST",
      body: {
        finding_id: findingId,
        question,
        project_id: projectId,
      },
    });
  }
}

export const m2Api = new Member2ApiClient();

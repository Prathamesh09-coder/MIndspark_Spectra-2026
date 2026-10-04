import { getSettings } from "../config/settings";
import { request } from "./client";
import { BackendScanResponse } from "../models/contracts";

export interface ScanTriggerResult {
  scan_id: string;
  status: string;
  project_id?: string;
}

export class Member1ApiClient {
  private get baseUrl(): string {
    return getSettings().m1Url;
  }

  /**
   * Trigger an authoritative M1 workspace scan via POST /api/v1/scans/trigger.
   */
  async triggerScan(projectId: string, projectPath: string): Promise<ScanTriggerResult> {
    return request<ScanTriggerResult>(this.baseUrl, "/api/v1/scans/trigger", {
      method: "POST",
      body: {
        project_id: projectId,
        project_path: projectPath,
      },
      timeoutMs: 120000,
    });
  }

  /**
   * Ingest an existing or generated OWASP dep-scan JSON payload into Member 1 / Member 2 state.
   */
  async ingestScanReport(scanId: string, projectId: string, reportPayload: Record<string, unknown>): Promise<{
    status: string;
    scan_id: string;
    project_id: string;
    findings_ingested: number;
    dependencies_ingested: number;
  }> {
    return request(this.baseUrl, `/api/v1/scans/${encodeURIComponent(scanId)}/ingest`, {
      method: "POST",
      params: { project_id: projectId },
      body: reportPayload,
      timeoutMs: 60000,
    });
  }

  /**
   * Fetch status / metadata of a scan from Member 1 / Member 2.
   */
  async getScan(scanId: string, projectId: string): Promise<BackendScanResponse> {
    return request(this.baseUrl, `/api/v1/scans/${encodeURIComponent(scanId)}`, {
      params: { project_id: projectId },
    });
  }
}

export const m1Api = new Member1ApiClient();

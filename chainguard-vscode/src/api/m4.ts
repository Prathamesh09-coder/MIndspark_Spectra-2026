import { getSettings } from "../config/settings.js";
import { request } from "./client.js";
import {
  VerificationRequest,
  VerificationResult,
  TrustReceipt,
} from "../models/contracts.js";

export class Member4ApiClient {
  private get baseUrl(): string {
    return getSettings().m4Url;
  }

  /**
   * Execute authoritative verification engine on post-apply workspace state.
   */
  async runVerification(payload: VerificationRequest): Promise<VerificationResult> {
    return request<VerificationResult>(this.baseUrl, "/api/verification/run", {
      method: "POST",
      body: payload,
    });
  }

  /**
   * Retrieve verification execution result by ID.
   */
  async getVerification(verificationId: string): Promise<VerificationResult> {
    return request<VerificationResult>(this.baseUrl, `/api/verification/${encodeURIComponent(verificationId)}`);
  }

  /**
   * Retrieve authoritative TrustReceipt by verification ID.
   */
  async getReceipt(verificationId: string): Promise<TrustReceipt> {
    return request<TrustReceipt>(this.baseUrl, `/api/receipts/${encodeURIComponent(verificationId)}`);
  }
}

export const m4Api = new Member4ApiClient();

import { getSettings } from "../config/settings";
import { logError, logInfo } from "../utils/output";

export class ChainGuardApiError extends Error {
  public status?: number;
  public endpoint: string;
  public backendDetail?: unknown;
  public userMessage: string;

  constructor(endpoint: string, status?: number, backendDetail?: unknown, customUserMessage?: string) {
    let detailStr = "";
    if (backendDetail && typeof backendDetail === "object" && "detail" in backendDetail) {
      detailStr = String((backendDetail as { detail: unknown }).detail);
    } else if (typeof backendDetail === "string") {
      detailStr = backendDetail;
    }

    const message = detailStr || (status ? `HTTP ${status}` : "Network/Connection Failure");
    super(`[ChainGuard API Error] ${endpoint} -> ${message}`);
    this.name = "ChainGuardApiError";
    this.status = status;
    this.endpoint = endpoint;
    this.backendDetail = backendDetail;

    if (customUserMessage) {
      this.userMessage = customUserMessage;
    } else if (status === 404 && (!detailStr || detailStr === "Not Found")) {
      this.userMessage = `Endpoint not found (HTTP 404): ${endpoint}`;
    } else if (detailStr) {
      this.userMessage = detailStr;
    } else if (status) {
      this.userMessage = `Server returned HTTP ${status} for ${endpoint}`;
    } else {
      this.userMessage = `Unable to connect to ${endpoint}. Check that the backend service is running.`;
    }
  }
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  params?: Record<string, string | number | boolean | undefined | null>;
  timeoutMs?: number;
}

export async function request<T>(baseUrl: string, path: string, options: RequestOptions = {}): Promise<T> {
  const settings = getSettings();
  const timeoutMs = options.timeoutMs ?? settings.requestTimeoutMs;

  let requestUrl = `${baseUrl}${path.startsWith("/") ? path : `/${path}`}`;

  if (options.params) {
    const searchParams = new URLSearchParams();
    for (const [key, value] of Object.entries(options.params)) {
      if (value !== undefined && value !== null) {
        searchParams.append(key, String(value));
      }
    }
    const qs = searchParams.toString();
    if (qs) {
      requestUrl += (requestUrl.includes("?") ? "&" : "?") + qs;
    }
  }

  const method = options.method || "GET";
  logInfo(`API Request: ${method} ${requestUrl}`);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(requestUrl, {
      method,
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
      },
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    if (!response.ok) {
      let errorBody: unknown = null;
      try {
        errorBody = await response.json();
      } catch {
        // Body was not JSON
      }
      logError(`API Error: ${method} ${requestUrl} -> Status ${response.status}`, errorBody);
      throw new ChainGuardApiError(requestUrl, response.status, errorBody);
    }

    if (response.status === 204) {
      logInfo(`API Response: ${method} ${requestUrl} -> Status ${response.status} (No Content)`);
      return {} as T;
    }

    const data = (await response.json()) as T;
    
    // Check if scan_id was returned
    if (data && typeof data === "object" && "scan_id" in data) {
      logInfo(`API Response: ${method} ${requestUrl} -> Status ${response.status} | scan_id="${(data as { scan_id: unknown }).scan_id}"`);
    } else {
      logInfo(`API Response: ${method} ${requestUrl} -> Status ${response.status}`);
    }

    return data;
  } catch (err: unknown) {
    if (err instanceof ChainGuardApiError) {
      throw err;
    }

    if (err instanceof Error && err.name === "AbortError") {
      logError(`API Timeout after ${timeoutMs}ms on ${method} ${requestUrl}`);
      throw new ChainGuardApiError(requestUrl, 408, undefined, `Request timed out after ${Math.round(timeoutMs / 1000)}s on ${method} ${requestUrl}`);
    }

    logError(`API Network Failure on ${method} ${requestUrl}`, err);
    throw new ChainGuardApiError(
      requestUrl,
      undefined,
      err instanceof Error ? err.message : String(err),
      `ChainGuard backend is unavailable on ${method} ${requestUrl}. Check that the service is running.`
    );
  } finally {
    clearTimeout(timer);
  }
}

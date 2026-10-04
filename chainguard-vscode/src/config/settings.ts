import * as vscode from "vscode";

export interface ChainGuardSettings {
  m1Url: string;
  m2Url: string;
  m3Url: string;
  m4Url: string;
  requestTimeoutMs: number;
}

export function getSettings(): ChainGuardSettings {
  const config = vscode.workspace.getConfiguration("chainguard");

  return {
    m1Url: config.get<string>("m1Url", "http://127.0.0.1:8000").replace(/\/+$/, ""),
    m2Url: config.get<string>("m2Url", "http://127.0.0.1:8000").replace(/\/+$/, ""),
    m3Url: config.get<string>("m3Url", "http://127.0.0.1:8001").replace(/\/+$/, ""),
    m4Url: config.get<string>("m4Url", "http://127.0.0.1:8002").replace(/\/+$/, ""),
    requestTimeoutMs: config.get<number>("requestTimeoutMs", 30000),
  };
}

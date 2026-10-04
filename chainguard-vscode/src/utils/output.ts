import * as vscode from "vscode";

let outputChannel: vscode.OutputChannel | undefined;

export function getOutputChannel(): vscode.OutputChannel {
  if (!outputChannel) {
    outputChannel = vscode.window.createOutputChannel("ChainGuard");
  }
  return outputChannel;
}

export function logInfo(message: string, data?: unknown): void {
  const channel = getOutputChannel();
  const timestamp = new Date().toISOString();
  if (data !== undefined) {
    channel.appendLine(`[${timestamp}] [INFO] ${message} ${typeof data === "object" ? JSON.stringify(data, null, 2) : String(data)}`);
  } else {
    channel.appendLine(`[${timestamp}] [INFO] ${message}`);
  }
}

export function logError(message: string, error?: unknown): void {
  const channel = getOutputChannel();
  const timestamp = new Date().toISOString();
  if (error instanceof Error) {
    channel.appendLine(`[${timestamp}] [ERROR] ${message}: ${error.message}\n${error.stack || ""}`);
  } else if (error !== undefined) {
    channel.appendLine(`[${timestamp}] [ERROR] ${message}: ${JSON.stringify(error)}`);
  } else {
    channel.appendLine(`[${timestamp}] [ERROR] ${message}`);
  }
}

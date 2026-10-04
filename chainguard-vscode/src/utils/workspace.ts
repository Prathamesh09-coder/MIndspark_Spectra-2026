import * as vscode from "vscode";
import * as path from "path";

export interface WorkspaceContext {
  folder: vscode.WorkspaceFolder;
  rootPath: string;
  projectName: string;
  projectId: string;
}

export function getActiveWorkspaceContext(): WorkspaceContext | null {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    return null;
  }

  // If active editor exists, select its workspace folder; otherwise take first folder
  let targetFolder = folders[0];
  const activeEditor = vscode.window.activeTextEditor;
  if (activeEditor) {
    const matching = vscode.workspace.getWorkspaceFolder(activeEditor.document.uri);
    if (matching) {
      targetFolder = matching;
    }
  }

  const rootPath = targetFolder.uri.fsPath;
  const projectName = targetFolder.name || path.basename(rootPath);
  // Clean slug project ID
  const projectId = projectName.toLowerCase().replace(/[^a-z0-9_-]/g, "-");

  return {
    folder: targetFolder,
    rootPath,
    projectName,
    projectId,
  };
}

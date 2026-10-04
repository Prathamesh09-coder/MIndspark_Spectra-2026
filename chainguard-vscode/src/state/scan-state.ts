import * as vscode from "vscode";
import { Member2FindingContract, BackendScanResponse } from "../models/contracts";

export class ScanState {
  private static instance: ScanState;

  private _projectId?: string;
  private _projectName?: string;
  private _latestScanId?: string;
  private _latestScan?: BackendScanResponse;
  private _findings: Member2FindingContract[] = [];
  private _isScanning = false;
  private _lastError?: string;
  private _lastScanTime?: string;

  private _onDidChange = new vscode.EventEmitter<void>();
  public readonly onDidChange: vscode.Event<void> = this._onDidChange.event;

  private constructor() {}

  public static getInstance(): ScanState {
    if (!ScanState.instance) {
      ScanState.instance = new ScanState();
    }
    return ScanState.instance;
  }

  public get projectId(): string | undefined {
    return this._projectId;
  }

  public get projectName(): string | undefined {
    return this._projectName;
  }

  public get latestScanId(): string | undefined {
    return this._latestScanId;
  }

  public get latestScan(): BackendScanResponse | undefined {
    return this._latestScan;
  }

  public get findings(): Member2FindingContract[] {
    return this._findings;
  }

  public get isScanning(): boolean {
    return this._isScanning;
  }

  public get lastError(): string | undefined {
    return this._lastError;
  }

  public get lastScanTime(): string | undefined {
    return this._lastScanTime;
  }

  public setScanning(isScanning: boolean): void {
    this._isScanning = isScanning;
    if (isScanning) {
      this._lastError = undefined;
    }
    this._onDidChange.fire();
  }

  public updateScanResults(params: {
    projectId: string;
    projectName: string;
    scanId?: string;
    scan?: BackendScanResponse;
    findings: Member2FindingContract[];
  }): void {
    this._projectId = params.projectId;
    this._projectName = params.projectName;
    this._latestScanId = params.scanId;
    this._latestScan = params.scan;
    this._findings = params.findings;
    this._isScanning = false;
    this._lastError = undefined;
    this._lastScanTime = new Date().toISOString();
    this._onDidChange.fire();
  }

  public setError(error: string): void {
    this._lastError = error;
    this._isScanning = false;
    this._onDidChange.fire();
  }

  public clear(): void {
    this._projectId = undefined;
    this._projectName = undefined;
    this._latestScanId = undefined;
    this._latestScan = undefined;
    this._findings = [];
    this._isScanning = false;
    this._lastError = undefined;
    this._lastScanTime = undefined;
    this._onDidChange.fire();
  }
}

export const scanState = ScanState.getInstance();

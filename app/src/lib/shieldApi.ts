import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { SHIELD_UI_CONFIG } from "./config";

export interface KernelWatchStatusDto {
  active: boolean;
  monitored_targets: string[];
  vault_path: string;
  auto_quarantine: boolean;
}

export interface FindingDto {
  rule_id: string;
  severity: string;
  file: string;
  line: number;
  message: string;
  hint: string | null;
}

export interface TimePointDto {
  timestamp_sec: number;
  errors: number;
  warnings: number;
  changed_files: number;
  high_entropy_files: number;
  duration_ms: number;
}

export interface HotspotDto {
  rel_path: string;
  ema_risk: number;
  hit_runs: number;
}

export interface QuarantineDto {
  id: string;
  original_path: string;
  sha256: string;
  reason: string;
  timestamp_sec: number;
  size_bytes: number;
}

export interface ShieldPulseDto {
  total_files: number;
  scanned_files: number;
  changed_files: number;
  high_entropy_files: number;
  error_count: number;
  warning_count: number;
  duration_ms: number;
  merkle_root: string;
  posture: "CALM" | "ELEVATED" | "LOCKDOWN" | string;
  recommended_interval_sec: number;
  threat_zscore: number;
  change_zscore: number;
  ransomware_spike: boolean;
  threat_spike: boolean;
  summary_note: string;
  findings: FindingDto[];
  auto_quarantined: QuarantineDto[];
  monitored_targets: string[];
  vault_path: string;
}

export interface OverviewDto {
  total_runs: number;
  posture: string;
  recommended_interval_sec: number;
  threat_zscore: number;
  change_zscore: number;
  ransomware_spike: boolean;
  threat_spike: boolean;
  summary_note: string;
  points: TimePointDto[];
  hotspots: HotspotDto[];
  vault_path: string;
}

export interface ImmuneDto {
  posture: string;
  recommended_interval_sec: number;
  suggested_mute_rules: [string, number][];
  blocked_critical_rules: string[];
  saved_path: string | null;
}

export interface CryptoActionDto {
  ok: boolean;
  message: string;
  merkle_root: string | null;
  public_key_hex: string | null;
}

export async function listSystemDrives(): Promise<string[]> {
  return invoke<string[]>("list_system_drives");
}

export async function startKernelWatch(
  workspacePath: string,
  autoQuarantine: boolean,
): Promise<KernelWatchStatusDto> {
  return invoke<KernelWatchStatusDto>("start_kernel_watch_cmd", {
    workspacePath,
    autoQuarantine,
  });
}

export async function stopKernelWatch(): Promise<KernelWatchStatusDto> {
  return invoke<KernelWatchStatusDto>("stop_kernel_watch_cmd");
}

export async function getKernelWatchStatus(): Promise<KernelWatchStatusDto> {
  return invoke<KernelWatchStatusDto>("get_kernel_watch_status");
}

export async function listenKernelEvents(
  handler: (payload: ShieldPulseDto) => void,
): Promise<UnlistenFn> {
  return listen<ShieldPulseDto>(SHIELD_UI_CONFIG.KERNEL_EVENT_CHANNEL, (ev) => {
    handler(ev.payload);
  });
}

export async function runShieldPulse(
  workspacePath: string,
  autoQuarantine: boolean,
): Promise<ShieldPulseDto> {
  return invoke<ShieldPulseDto>("shield_pulse", { workspacePath, autoQuarantine });
}

export async function fetchOverview(workspacePath: string): Promise<OverviewDto> {
  return invoke<OverviewDto>("get_timeseries_overview", { workspacePath });
}

export async function runImmuneCalibration(workspacePath: string, apply: boolean): Promise<ImmuneDto> {
  return invoke<ImmuneDto>("run_immune_calibration", { workspacePath, apply });
}

export async function quarantineThreat(workspacePath: string, filePath: string, reason: string): Promise<QuarantineDto> {
  return invoke<QuarantineDto>("quarantine_threat", { workspacePath, filePath, reason });
}

export async function listQuarantine(workspacePath: string): Promise<QuarantineDto[]> {
  return invoke<QuarantineDto[]>("list_quarantine_items", { workspacePath });
}

export async function restoreQuarantine(workspacePath: string, id: string): Promise<QuarantineDto> {
  return invoke<QuarantineDto>("restore_quarantine_item", { workspacePath, id });
}

export async function cryptoKeygen(workspacePath: string): Promise<CryptoActionDto> {
  return invoke<CryptoActionDto>("crypto_keygen", { workspacePath });
}

export async function cryptoSign(workspacePath: string): Promise<CryptoActionDto> {
  return invoke<CryptoActionDto>("crypto_sign_workspace", { workspacePath });
}

export async function cryptoVerify(workspacePath: string): Promise<CryptoActionDto> {
  return invoke<CryptoActionDto>("crypto_verify_workspace", { workspacePath });
}

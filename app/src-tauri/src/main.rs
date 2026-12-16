// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use synapse_security::config::{
    AUTO_QUARANTINE_MAX_PER_PULSE, ED25519_KEY_FILE_NAME, ED25519_PUB_FILE_NAME,
    KERNEL_WATCH_DEBOUNCE_MS, KERNEL_WATCH_EVENT_CHANNEL, STATE_DIR_NAME,
};
use synapse_security::{
    analyze_security_trend, calibrate_immune_policy, compute_security_hotspots,
    default_attestation_path, evaluate_immune_posture, generate_ed25519_keypair, hex_decode,
    hex_encode, list_available_drives, list_quarantined, quarantine_file,
    resolve_all_drives_state_root, resolve_state_root, restore_quarantined, run_drive_watch_pulse,
    sign_workspace_ed25519, start_kernel_watch, verify_workspace_attestation, DriveWatchCache,
    KernelWatchConfig, KernelWatchHandle, SecurityAttestation, SecurityEngine,
    SecurityTimeSeriesStore, WatchOptions,
};
use tauri::Emitter;

const ALL_DRIVES_TOKEN: &str = "ALL_DRIVES";

struct ShieldState {
    drive_caches: Arc<Mutex<HashMap<String, DriveWatchCache>>>,
    kernel_watch: Mutex<Option<KernelWatchHandle>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct KernelWatchStatusDto {
    active: bool,
    monitored_targets: Vec<String>,
    vault_path: String,
    auto_quarantine: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FindingDto {
    rule_id: String,
    severity: String,
    file: String,
    line: usize,
    message: String,
    hint: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TimePointDto {
    timestamp_sec: u64,
    errors: usize,
    warnings: usize,
    changed_files: usize,
    high_entropy_files: usize,
    duration_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct HotspotDto {
    rel_path: String,
    ema_risk: f64,
    hit_runs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuarantineDto {
    id: String,
    original_path: String,
    sha256: String,
    reason: String,
    timestamp_sec: u64,
    size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShieldPulseDto {
    total_files: usize,
    scanned_files: usize,
    changed_files: usize,
    high_entropy_files: usize,
    error_count: usize,
    warning_count: usize,
    duration_ms: u64,
    merkle_root: String,
    posture: String,
    recommended_interval_sec: u64,
    threat_zscore: f64,
    change_zscore: f64,
    ransomware_spike: bool,
    threat_spike: bool,
    summary_note: String,
    findings: Vec<FindingDto>,
    auto_quarantined: Vec<QuarantineDto>,
    monitored_targets: Vec<String>,
    vault_path: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct OverviewDto {
    total_runs: usize,
    posture: String,
    recommended_interval_sec: u64,
    threat_zscore: f64,
    change_zscore: f64,
    ransomware_spike: bool,
    threat_spike: bool,
    summary_note: String,
    points: Vec<TimePointDto>,
    hotspots: Vec<HotspotDto>,
    vault_path: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ImmuneDto {
    posture: String,
    recommended_interval_sec: u64,
    suggested_mute_rules: Vec<(String, usize)>,
    blocked_critical_rules: Vec<String>,
    saved_path: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CryptoActionDto {
    ok: bool,
    message: String,
    merkle_root: Option<String>,
    public_key_hex: Option<String>,
}

fn is_all_drives(workspace_path: &Option<String>) -> bool {
    workspace_path
        .as_deref()
        .map(|s| s.trim().eq_ignore_ascii_case(ALL_DRIVES_TOKEN))
        .unwrap_or(false)
}

fn resolve_targets_and_state_root(workspace_path: Option<String>) -> (String, Vec<PathBuf>, PathBuf) {
    if is_all_drives(&workspace_path) {
        let targets = list_available_drives()
            .into_iter()
            .map(PathBuf::from)
            .collect();
        let state_root = resolve_all_drives_state_root();
        return (ALL_DRIVES_TOKEN.to_string(), targets, state_root);
    }
    let root = workspace_path
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let key = root.to_string_lossy().to_string();
    let state_root = resolve_state_root(&root);
    (key, vec![root], state_root)
}

fn resolve_state_root_only(workspace_path: Option<String>) -> PathBuf {
    resolve_targets_and_state_root(workspace_path).2
}

#[tauri::command]
fn list_system_drives() -> Vec<String> {
    list_available_drives()
}

#[tauri::command]
fn start_kernel_watch_cmd(
    app: tauri::AppHandle,
    workspace_path: Option<String>,
    auto_quarantine: Option<bool>,
    state: tauri::State<'_, ShieldState>,
) -> Result<KernelWatchStatusDto, String> {
    let mut guard = state
        .kernel_watch
        .lock()
        .map_err(|_| "커널 감시 상태 잠금 획득 실패".to_string())?;
    if let Some(old) = guard.take() {
        old.stop();
    }

    let (_, targets, state_root) = resolve_targets_and_state_root(workspace_path);
    let enable_auto_q = auto_quarantine.unwrap_or(true);
    let cfg = KernelWatchConfig {
        auto_quarantine: enable_auto_q,
        max_auto_quarantine: AUTO_QUARANTINE_MAX_PER_PULSE,
        debounce_ms: KERNEL_WATCH_DEBOUNCE_MS,
    };

    let app_handle = app.clone();
    let handle = start_kernel_watch(targets, state_root, cfg, move |ev| {
        let dto = ShieldPulseDto {
            total_files: ev.changed_files,
            scanned_files: ev.scanned_files,
            changed_files: ev.changed_files,
            high_entropy_files: ev.high_entropy_files,
            error_count: ev.error_count,
            warning_count: ev.warning_count,
            duration_ms: ev.duration_ms,
            merkle_root: String::new(),
            posture: ev.posture.as_str().to_string(),
            recommended_interval_sec: ev.posture.recommended_watch_interval_sec(),
            threat_zscore: ev.trend.threat_zscore_x100 as f64 / 100.0,
            change_zscore: ev.trend.change_zscore_x100 as f64 / 100.0,
            ransomware_spike: ev.trend.ransomware_spike_detected,
            threat_spike: ev.trend.threat_spike_detected,
            summary_note: ev.trend.summary_note,
            findings: ev
                .findings
                .into_iter()
                .take(150)
                .map(|f| FindingDto {
                    rule_id: f.rule_id,
                    severity: f.severity.as_str().to_string(),
                    file: f.file.display().to_string(),
                    line: f.line,
                    message: f.message,
                    hint: f.hint,
                })
                .collect(),
            auto_quarantined: ev
                .auto_quarantined
                .into_iter()
                .map(|q| QuarantineDto {
                    id: q.id,
                    original_path: q.original_path,
                    sha256: q.sha256,
                    reason: q.reason,
                    timestamp_sec: q.timestamp_sec,
                    size_bytes: q.size_bytes,
                })
                .collect(),
            monitored_targets: ev.monitored_targets,
            vault_path: ev.vault_path,
        };
        let _ = app_handle.emit(KERNEL_WATCH_EVENT_CHANNEL, dto);
    })?;

    let status = KernelWatchStatusDto {
        active: true,
        monitored_targets: handle.monitored_targets.clone(),
        vault_path: handle.vault_path.clone(),
        auto_quarantine: handle.auto_quarantine,
    };
    *guard = Some(handle);
    Ok(status)
}

#[tauri::command]
fn stop_kernel_watch_cmd(
    state: tauri::State<'_, ShieldState>,
) -> Result<KernelWatchStatusDto, String> {
    let mut guard = state
        .kernel_watch
        .lock()
        .map_err(|_| "커널 감시 상태 잠금 획득 실패".to_string())?;
    if let Some(old) = guard.take() {
        old.stop();
    }
    Ok(KernelWatchStatusDto {
        active: false,
        monitored_targets: Vec::new(),
        vault_path: String::new(),
        auto_quarantine: false,
    })
}

#[tauri::command]
fn get_kernel_watch_status(
    state: tauri::State<'_, ShieldState>,
) -> Result<KernelWatchStatusDto, String> {
    let guard = state
        .kernel_watch
        .lock()
        .map_err(|_| "커널 감시 상태 잠금 획득 실패".to_string())?;
    Ok(match guard.as_ref() {
        Some(h) if h.is_running() => KernelWatchStatusDto {
            active: true,
            monitored_targets: h.monitored_targets.clone(),
            vault_path: h.vault_path.clone(),
            auto_quarantine: h.auto_quarantine,
        },
        _ => KernelWatchStatusDto {
            active: false,
            monitored_targets: Vec::new(),
            vault_path: String::new(),
            auto_quarantine: false,
        },
    })
}

#[tauri::command]
async fn shield_pulse(
    workspace_path: Option<String>,
    auto_quarantine: Option<bool>,
    state: tauri::State<'_, ShieldState>,
) -> Result<ShieldPulseDto, String> {
    let caches = Arc::clone(&state.drive_caches);
    let enable_auto_q = auto_quarantine.unwrap_or(true);

    tauri::async_runtime::spawn_blocking(move || {
        let (cache_key, targets, state_root) = resolve_targets_and_state_root(workspace_path);
        let engine = SecurityEngine::default();
        let options = WatchOptions {
            auto_quarantine: enable_auto_q,
            max_auto_quarantine: AUTO_QUARANTINE_MAX_PER_PULSE,
            incremental_zero_read: true,
        };

        let mut map_guard = caches
            .lock()
            .map_err(|_| "드라이브 감시 캐시 잠금 획득 실패".to_string())?;
        let cache = map_guard.entry(cache_key).or_default();
        let pulse = run_drive_watch_pulse(&targets, &state_root, &engine, cache, &options)?;

        let findings = pulse
            .findings
            .into_iter()
            .take(150)
            .map(|f| FindingDto {
                rule_id: f.rule_id,
                severity: f.severity.as_str().to_string(),
                file: f.file.display().to_string(),
                line: f.line,
                message: f.message,
                hint: f.hint,
            })
            .collect();

        let auto_quarantined = pulse
            .auto_quarantined
            .into_iter()
            .map(|e| QuarantineDto {
                id: e.id,
                original_path: e.original_path,
                sha256: e.sha256,
                reason: e.reason,
                timestamp_sec: e.timestamp_sec,
                size_bytes: e.size_bytes,
            })
            .collect();

        Ok(ShieldPulseDto {
            total_files: pulse.total_files,
            scanned_files: pulse.scanned_files,
            changed_files: pulse.changed_files,
            high_entropy_files: pulse.high_entropy_files,
            error_count: pulse.error_count,
            warning_count: pulse.warning_count,
            duration_ms: pulse.duration_ms,
            merkle_root: pulse.merkle_root,
            posture: pulse.posture.as_str().to_string(),
            recommended_interval_sec: pulse.posture.recommended_watch_interval_sec(),
            threat_zscore: pulse.trend.threat_zscore_x100 as f64 / 100.0,
            change_zscore: pulse.trend.change_zscore_x100 as f64 / 100.0,
            ransomware_spike: pulse.trend.ransomware_spike_detected,
            threat_spike: pulse.trend.threat_spike_detected,
            summary_note: pulse.trend.summary_note,
            findings,
            auto_quarantined,
            monitored_targets: pulse.monitored_targets,
            vault_path: state_root.display().to_string(),
        })
    })
    .await
    .map_err(|e| format!("비동기 드라이브 감시 스레드 오류: {e}"))?
}

#[tauri::command]
fn get_timeseries_overview(workspace_path: Option<String>) -> Result<OverviewDto, String> {
    let state_root = resolve_state_root_only(workspace_path);
    let store = SecurityTimeSeriesStore::load(&state_root);
    let trend = analyze_security_trend(&store.records);
    let posture = evaluate_immune_posture(&store.records);

    let start = store.records.len().saturating_sub(30);
    let points: Vec<TimePointDto> = store.records[start..]
        .iter()
        .map(|r| TimePointDto {
            timestamp_sec: r.timestamp_sec,
            errors: r.error_count,
            warnings: r.warning_count,
            changed_files: r.changed_files,
            high_entropy_files: r.high_entropy_files,
            duration_ms: r.duration_ms,
        })
        .collect();

    let hotspots = compute_security_hotspots(&store.records, 10)
        .into_iter()
        .map(|h| HotspotDto {
            rel_path: h.rel_path,
            ema_risk: h.ema_risk_x1000 as f64 / 1000.0,
            hit_runs: h.hit_runs,
        })
        .collect();

    Ok(OverviewDto {
        total_runs: trend.total_runs,
        posture: posture.as_str().to_string(),
        recommended_interval_sec: posture.recommended_watch_interval_sec(),
        threat_zscore: trend.threat_zscore_x100 as f64 / 100.0,
        change_zscore: trend.change_zscore_x100 as f64 / 100.0,
        ransomware_spike: trend.ransomware_spike_detected,
        threat_spike: trend.threat_spike_detected,
        summary_note: trend.summary_note,
        points,
        hotspots,
        vault_path: state_root.display().to_string(),
    })
}

#[tauri::command]
fn run_immune_calibration(
    workspace_path: Option<String>,
    apply: bool,
) -> Result<ImmuneDto, String> {
    let state_root = resolve_state_root_only(workspace_path);
    let store = SecurityTimeSeriesStore::load(&state_root);
    let rep = calibrate_immune_policy(&state_root, &store.records, apply)?;
    Ok(ImmuneDto {
        posture: rep.posture.as_str().to_string(),
        recommended_interval_sec: rep.recommended_interval_sec,
        suggested_mute_rules: rep.suggested_mute_rules,
        blocked_critical_rules: rep.blocked_critical_rules,
        saved_path: rep.saved_path,
    })
}

#[tauri::command]
fn quarantine_threat(
    workspace_path: Option<String>,
    file_path: String,
    reason: String,
) -> Result<QuarantineDto, String> {
    let state_root = resolve_state_root_only(workspace_path);
    let entry = quarantine_file(&state_root, Path::new(&file_path), &reason)?;
    Ok(QuarantineDto {
        id: entry.id,
        original_path: entry.original_path,
        sha256: entry.sha256,
        reason: entry.reason,
        timestamp_sec: entry.timestamp_sec,
        size_bytes: entry.size_bytes,
    })
}

#[tauri::command]
fn list_quarantine_items(workspace_path: Option<String>) -> Result<Vec<QuarantineDto>, String> {
    let state_root = resolve_state_root_only(workspace_path);
    Ok(list_quarantined(&state_root)
        .into_iter()
        .map(|e| QuarantineDto {
            id: e.id,
            original_path: e.original_path,
            sha256: e.sha256,
            reason: e.reason,
            timestamp_sec: e.timestamp_sec,
            size_bytes: e.size_bytes,
        })
        .collect())
}

#[tauri::command]
fn restore_quarantine_item(
    workspace_path: Option<String>,
    id: String,
) -> Result<QuarantineDto, String> {
    let state_root = resolve_state_root_only(workspace_path);
    let e = restore_quarantined(&state_root, &id)?;
    Ok(QuarantineDto {
        id: e.id,
        original_path: e.original_path,
        sha256: e.sha256,
        reason: e.reason,
        timestamp_sec: e.timestamp_sec,
        size_bytes: e.size_bytes,
    })
}

#[tauri::command]
fn crypto_keygen(workspace_path: Option<String>) -> Result<CryptoActionDto, String> {
    let state_root = resolve_state_root_only(workspace_path);
    let dir = state_root.join(STATE_DIR_NAME);
    fs::create_dir_all(&dir).map_err(|e| format!("키 디렉토리 생성 실패: {e}"))?;
    let kp = generate_ed25519_keypair()?;
    fs::write(dir.join(ED25519_KEY_FILE_NAME), format!("{}\n", hex_encode(&kp.seed)))
        .map_err(|e| format!("개인키 저장 실패: {e}"))?;
    let pk_hex = hex_encode(&kp.public_key);
    fs::write(dir.join(ED25519_PUB_FILE_NAME), format!("{pk_hex}\n"))
        .map_err(|e| format!("공개키 저장 실패: {e}"))?;
    Ok(CryptoActionDto {
        ok: true,
        message: "RFC 8032 Ed25519 서명 키쌍 생성 완료".to_string(),
        merkle_root: None,
        public_key_hex: Some(pk_hex),
    })
}

#[tauri::command]
async fn crypto_sign_workspace(workspace_path: Option<String>) -> Result<CryptoActionDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if is_all_drives(&workspace_path) {
            return Err("전체 드라이브 모드는 머클 서명 대신 특정 폴더 또는 드라이브를 지정하세요.".to_string());
        }
        let (_, targets, state_root) = resolve_targets_and_state_root(workspace_path);
        let root = targets
            .into_iter()
            .next()
            .ok_or_else(|| "서명 대상 경로가 없습니다.".to_string())?;
        let key_file = state_root.join(STATE_DIR_NAME).join(ED25519_KEY_FILE_NAME);
        let seed_hex = fs::read_to_string(&key_file)
            .map_err(|_| "개인키가 없습니다. 먼저 Ed25519 키쌍을 생성하세요.".to_string())?;
        let seed: [u8; 32] = hex_decode(&seed_hex)?
            .try_into()
            .map_err(|_| "유효하지 않은 Ed25519 개인키입니다.".to_string())?;
        let engine = SecurityEngine::default();
        let report = engine.scan_path(&root)?;
        let att = sign_workspace_ed25519(
            &root,
            report.error_count(),
            report.warning_count(),
            &[],
            engine.threads,
            &seed,
        )?;
        let dest = default_attestation_path(&state_root);
        if let Some(p) = dest.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::write(&dest, att.to_json()).map_err(|e| format!("증명서 저장 실패: {e}"))?;
        Ok(CryptoActionDto {
            ok: true,
            message: format!("대상 {}개 파일 Ed25519 서명 완료", att.total_files),
            merkle_root: Some(att.merkle_root),
            public_key_hex: att.public_key_hex,
        })
    })
    .await
    .map_err(|e| format!("서명 작업 오류: {e}"))?
}

#[tauri::command]
async fn crypto_verify_workspace(workspace_path: Option<String>) -> Result<CryptoActionDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if is_all_drives(&workspace_path) {
            return Err("전체 드라이브 모드는 특정 폴더 또는 드라이브를 지정해 검증하세요.".to_string());
        }
        let (_, targets, state_root) = resolve_targets_and_state_root(workspace_path);
        let root = targets
            .into_iter()
            .next()
            .ok_or_else(|| "검증 대상 경로가 없습니다.".to_string())?;
        let pub_hex = fs::read_to_string(state_root.join(STATE_DIR_NAME).join(ED25519_PUB_FILE_NAME))
            .map_err(|_| "신뢰된 공개키(ed25519.pub)가 없습니다.".to_string())?;
        let pub_arr: [u8; 32] = hex_decode(&pub_hex)?
            .try_into()
            .map_err(|_| "유효하지 않은 Ed25519 공개키입니다.".to_string())?;
        let att_text = fs::read_to_string(default_attestation_path(&state_root))
            .map_err(|_| "증명서(attestation.json)가 없습니다. 먼저 서명하세요.".to_string())?;
        let att = SecurityAttestation::from_json(&att_text)?;
        let threads = SecurityEngine::default().threads;
        let res = verify_workspace_attestation(&root, &[], threads, &att, Some(&pub_arr), false, None)?;
        Ok(CryptoActionDto {
            ok: res.valid,
            message: res.message,
            merkle_root: Some(res.actual_merkle_root),
            public_key_hex: Some(pub_hex.trim().to_string()),
        })
    })
    .await
    .map_err(|e| format!("검증 작업 오류: {e}"))?
}

fn main() {
    tauri::Builder::default()
        .manage(ShieldState {
            drive_caches: Arc::new(Mutex::new(HashMap::new())),
            kernel_watch: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            list_system_drives,
            start_kernel_watch_cmd,
            stop_kernel_watch_cmd,
            get_kernel_watch_status,
            shield_pulse,
            get_timeseries_overview,
            run_immune_calibration,
            quarantine_threat,
            list_quarantine_items,
            restore_quarantine_item,
            crypto_keygen,
            crypto_sign_workspace,
            crypto_verify_workspace
        ])
        .run(tauri::generate_context!())
        .expect("Synapse Security Shield 실행 실패");
}

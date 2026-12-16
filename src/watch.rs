//! 실시간 보안 감시 엔진 (드라이브 전체 증분 0-Read 감시 + 고엔트로피 랜섬웨어 탐지 + 자동 격리 + 시계열 기록 + 면역 태세 갱신)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use crate::adaptive::{
    analyze_security_trend, evaluate_immune_posture, ImmunePolicy, ImmunePosture,
    SecurityTelemetryRecord, SecurityTimeSeriesStore, SecurityTrendReport,
};
use crate::config::AUTO_QUARANTINE_MAX_PER_PULSE;
use crate::crypto::{compute_merkle_root_from_leaves, sha256_hex, sha256_raw};
use crate::pool;
use crate::quarantine::{
    is_quarantine_protected_path, quarantine_file, resolve_state_root, should_auto_quarantine,
    QuarantinedEntry,
};
use crate::scanner::{self, DiscoveredFile, SecurityFinding, Severity};
use crate::SecurityEngine;

/// 0-Read 증분 감시용 파일 메타데이터 스탬프
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub mtime_sec: u64,
    pub size_bytes: u64,
}

/// 드라이브/경로별 0-Read 증분 스캔 캐시
#[derive(Debug, Default)]
pub struct DriveWatchCache {
    pub stamps: HashMap<PathBuf, FileStamp>,
    pub cached_findings: HashMap<PathBuf, Vec<SecurityFinding>>,
}

/// 실시간 감시 및 자동 격리 옵션
#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub auto_quarantine: bool,
    pub max_auto_quarantine: usize,
    pub incremental_zero_read: bool,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            auto_quarantine: true,
            max_auto_quarantine: AUTO_QUARANTINE_MAX_PER_PULSE,
            incremental_zero_read: true,
        }
    }
}

/// 실시간 감시 1회 펄스 결과
#[derive(Debug, Clone)]
pub struct WatchPulseReport {
    pub total_files: usize,
    pub scanned_files: usize,
    pub changed_files: usize,
    pub high_entropy_files: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub duration_ms: u64,
    pub merkle_root: String,
    pub posture: ImmunePosture,
    pub trend: SecurityTrendReport,
    pub findings: Vec<SecurityFinding>,
    pub auto_quarantined: Vec<QuarantinedEntry>,
    pub monitored_targets: Vec<String>,
}

/// 현재 시스템에서 감시 가능한 모든 드라이브 루트 목록 조회 (외부 크레이트 0개)
pub fn list_available_drives() -> Vec<String> {
    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        for b in b'A'..=b'Z' {
            let root = format!("{}:\\", b as char);
            if Path::new(&root).exists() {
                drives.push(root);
            }
        }
        drives
    }
    #[cfg(not(windows))]
    {
        vec!["/".to_string()]
    }
}

/// 전체 드라이브 통합 모드 상태 저장 루트 경로
pub fn resolve_all_drives_state_root() -> PathBuf {
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app)
            .join("SynapseSecurity")
            .join("vaults")
            .join("ALL_DRIVES");
    }
    std::env::temp_dir().join("SynapseSecurity").join("ALL_DRIVES")
}

fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    let mtime_sec = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some(FileStamp {
        mtime_sec,
        size_bytes: meta.len(),
    })
}

/// 기존 호환 단일 경로 감시 펄스 (자동 격리 OFF 기본 — CLI 및 기존 테스트 호환)
pub fn run_watch_pulse(
    target: &Path,
    engine: &SecurityEngine,
    prev_hashes: &mut HashMap<String, String>,
) -> Result<WatchPulseReport, String> {
    let t0 = Instant::now();
    let root = if target.is_file() {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        target.to_path_buf()
    };
    let state_root = resolve_state_root(&root);

    let files = scanner::discover_files(target, &engine.extra_ignores)?;
    let total_files = files.len();

    let hashed: Vec<(String, String, [u8; 32])> = pool::parallel_map(&files, engine.threads, |f| {
        let bytes = fs::read(&f.path).unwrap_or_default();
        let h = sha256_hex(&bytes);
        let leaf = sha256_raw(format!("LEAF:{}:{h}", f.rel_path).as_bytes());
        (f.rel_path.clone(), h, leaf)
    });

    let mut changed_files = 0usize;
    let mut leaves = Vec::with_capacity(total_files);
    let mut next_hashes = HashMap::with_capacity(total_files);
    for (rel, h, leaf) in hashed {
        if !prev_hashes.is_empty() && prev_hashes.get(&rel).map(|s| s.as_str()) != Some(h.as_str()) {
            changed_files += 1;
        }
        next_hashes.insert(rel, h);
        leaves.push(leaf);
    }
    *prev_hashes = next_hashes;
    let merkle_root = compute_merkle_root_from_leaves(&leaves);

    let report = engine.scan_path(target)?;
    let high_entropy_files = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SEC-ENTROPY-001")
        .count();

    let threat_files: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Warning)
        .map(|f| {
            f.file
                .strip_prefix(&root)
                .unwrap_or(&f.file)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let duration_ms = t0.elapsed().as_millis() as u64;
    let rec = SecurityTelemetryRecord {
        timestamp_sec: SecurityTelemetryRecord::now_unix_sec(),
        total_files,
        changed_files,
        high_entropy_files,
        error_count: report.error_count(),
        warning_count: report.warning_count(),
        duration_ms,
        merkle_root: merkle_root.clone(),
        threat_files,
        allowed_rules: Vec::new(),
    };

    let mut store = SecurityTimeSeriesStore::load(&state_root);
    let _ = SecurityTimeSeriesStore::append(&state_root, &rec);
    store.records.push(rec);

    let trend = analyze_security_trend(&store.records);
    let posture = evaluate_immune_posture(&store.records);

    Ok(WatchPulseReport {
        total_files,
        scanned_files: total_files,
        changed_files,
        high_entropy_files,
        error_count: report.error_count(),
        warning_count: report.warning_count(),
        duration_ms,
        merkle_root,
        posture,
        trend,
        findings: report.findings,
        auto_quarantined: Vec::new(),
        monitored_targets: vec![root.display().to_string()],
    })
}

/// 드라이브 전체 / 다중 경로 증분 0-Read 보안 감시 + 치명 위협 자동 격리 펄스
pub fn run_drive_watch_pulse(
    targets: &[PathBuf],
    state_root: &Path,
    engine: &SecurityEngine,
    cache: &mut DriveWatchCache,
    options: &WatchOptions,
) -> Result<WatchPulseReport, String> {
    if targets.is_empty() {
        return Err("감시할 드라이브 또는 경로가 지정되지 않았습니다.".to_string());
    }
    let t0 = Instant::now();
    let immune_policy = ImmunePolicy::load(state_root);

    let mut all_files: Vec<DiscoveredFile> = Vec::new();
    let mut monitored_targets = Vec::new();
    for target in targets {
        if !target.exists() {
            continue;
        }
        monitored_targets.push(target.display().to_string());
        if let Ok(mut found) = scanner::discover_files(target, &engine.extra_ignores) {
            all_files.append(&mut found);
        }
    }
    if monitored_targets.is_empty() {
        return Err("유효한 감시 대상 드라이브/경로를 찾을 수 없습니다.".to_string());
    }

    let total_files = all_files.len();
    let is_first_run = cache.stamps.is_empty();

    let mut to_scan: Vec<DiscoveredFile> = Vec::new();
    let mut next_stamps: HashMap<PathBuf, FileStamp> = HashMap::with_capacity(total_files);
    let mut changed_files = 0usize;
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(total_files);

    // 멀티스레드 병렬 메타데이터 스탬프 + 리프 해시 계산
    let stamped: Vec<(DiscoveredFile, Option<(FileStamp, [u8; 32])>)> =
        pool::parallel_map(&all_files, engine.threads, |f| {
            let pair = read_file_stamp(&f.path).map(|stamp| {
                let leaf = sha256_raw(
                    format!("STAMP:{}:{}:{}", f.path.display(), stamp.mtime_sec, stamp.size_bytes)
                        .as_bytes(),
                );
                (stamp, leaf)
            });
            (f.clone(), pair)
        });

    for (f, pair) in stamped {
        let Some((stamp, leaf)) = pair else {
            continue;
        };
        leaves.push(leaf);

        let unchanged = options.incremental_zero_read
            && cache.stamps.get(&f.path).copied() == Some(stamp)
            && cache.cached_findings.contains_key(&f.path);

        next_stamps.insert(f.path.clone(), stamp);
        if !unchanged {
            if !is_first_run {
                changed_files += 1;
            }
            to_scan.push(f);
        }
    }

    let scanned_files = to_scan.len();
    let scanned_results: Vec<(PathBuf, Vec<SecurityFinding>)> =
        pool::parallel_map(&to_scan, engine.threads, |f| {
            let mut findings = scanner::scan_single_file(f, &immune_policy);
            if engine.strict {
                for item in &mut findings {
                    if item.severity == Severity::Warning {
                        item.severity = Severity::Error;
                    }
                }
            }
            (f.path.clone(), findings)
        });

    for (path, findings) in scanned_results {
        cache.cached_findings.insert(path, findings);
    }
    // 삭제/격리된 파일은 캐시에서 정리
    cache.cached_findings.retain(|p, _| next_stamps.contains_key(p));
    cache.stamps = next_stamps;

    let mut all_findings: Vec<SecurityFinding> = cache
        .cached_findings
        .values()
        .flat_map(|v| v.iter().cloned())
        .collect();
    all_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let high_entropy_files = all_findings
        .iter()
        .filter(|f| f.rule_id == "SEC-ENTROPY-001")
        .count();
    let error_count = all_findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warning_count = all_findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();

    // 치명 위협 자동 격리 (시스템 보호 경로는 절대 격리 금지)
    let mut auto_quarantined: Vec<QuarantinedEntry> = Vec::new();
    let mut quarantined_paths: HashSet<PathBuf> = HashSet::new();
    if options.auto_quarantine {
        for f in &all_findings {
            if auto_quarantined.len() >= options.max_auto_quarantine {
                break;
            }
            if quarantined_paths.contains(&f.file) {
                continue;
            }
            if !should_auto_quarantine(&f.rule_id) || is_quarantine_protected_path(&f.file) {
                continue;
            }
            let reason = format!("[자동격리:{}] {}", f.rule_id, f.message);
            if let Ok(entry) = quarantine_file(state_root, &f.file, &reason) {
                quarantined_paths.insert(f.file.clone());
                cache.stamps.remove(&f.file);
                cache.cached_findings.remove(&f.file);
                auto_quarantined.push(entry);
            }
        }
    }

    let threat_files: Vec<String> = all_findings
        .iter()
        .filter(|f| f.severity >= Severity::Warning)
        .map(|f| f.file.to_string_lossy().replace('\\', "/"))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let merkle_root = compute_merkle_root_from_leaves(&leaves);
    let duration_ms = t0.elapsed().as_millis() as u64;
    let rec = SecurityTelemetryRecord {
        timestamp_sec: SecurityTelemetryRecord::now_unix_sec(),
        total_files,
        changed_files,
        high_entropy_files,
        error_count,
        warning_count,
        duration_ms,
        merkle_root: merkle_root.clone(),
        threat_files,
        allowed_rules: Vec::new(),
    };

    let mut store = SecurityTimeSeriesStore::load(state_root);
    let _ = SecurityTimeSeriesStore::append(state_root, &rec);
    store.records.push(rec);

    let trend = analyze_security_trend(&store.records);
    let posture = evaluate_immune_posture(&store.records);

    // 자동 격리 완료된 파일의 위협은 현재 잔존 위협 목록에서 분리
    let remaining_findings: Vec<SecurityFinding> = all_findings
        .into_iter()
        .filter(|f| !quarantined_paths.contains(&f.file))
        .collect();

    Ok(WatchPulseReport {
        total_files,
        scanned_files,
        changed_files,
        high_entropy_files,
        error_count,
        warning_count,
        duration_ms,
        merkle_root,
        posture,
        trend,
        findings: remaining_findings,
        auto_quarantined,
        monitored_targets,
    })
}

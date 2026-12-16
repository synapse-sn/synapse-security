//! 보안 시계열(Time-Series) 텔레메트리 저장소 · Z-Score 이상 탐지 · EMA 위험 핫스팟

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{
    ANOMALY_ZSCORE_X100, DRIFT_MIN_RUNS, EMA_ALPHA_DEN, EMA_ALPHA_NUM, STATE_DIR_NAME,
    TELEMETRY_FILE_NAME, TELEMETRY_MAX_RECORDS,
};

/// 단일 보안 스캔/감시 시계열 레코드
#[derive(Debug, Clone)]
pub struct SecurityTelemetryRecord {
    pub timestamp_sec: u64,
    pub total_files: usize,
    pub changed_files: usize,
    pub high_entropy_files: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub duration_ms: u64,
    pub merkle_root: String,
    pub threat_files: Vec<String>,
    pub allowed_rules: Vec<String>,
}

impl SecurityTelemetryRecord {
    pub fn now_unix_sec() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn to_tsv_line(&self) -> String {
        let tf = self.threat_files.join(",");
        let ar = self.allowed_rules.join(",");
        format!(
            "S1\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.timestamp_sec,
            self.total_files,
            self.changed_files,
            self.high_entropy_files,
            self.error_count,
            self.warning_count,
            self.duration_ms,
            self.merkle_root,
            tf,
            ar
        )
    }

    pub fn from_tsv_line(line: &str) -> Option<Self> {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() < 11 || p[0] != "S1" {
            return None;
        }
        Some(Self {
            timestamp_sec: p[1].parse().ok()?,
            total_files: p[2].parse().ok()?,
            changed_files: p[3].parse().ok()?,
            high_entropy_files: p[4].parse().ok()?,
            error_count: p[5].parse().ok()?,
            warning_count: p[6].parse().ok()?,
            duration_ms: p[7].parse().ok()?,
            merkle_root: p[8].to_string(),
            threat_files: p[9]
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
            allowed_rules: p[10]
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
        })
    }
}

/// 시계열 저장소 (`.synapse-security/security_ts.tsdb`)
#[derive(Debug, Default, Clone)]
pub struct SecurityTimeSeriesStore {
    pub records: Vec<SecurityTelemetryRecord>,
}

impl SecurityTimeSeriesStore {
    pub fn load(root: &Path) -> Self {
        let path = root.join(STATE_DIR_NAME).join(TELEMETRY_FILE_NAME);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut records: Vec<SecurityTelemetryRecord> = text
            .lines()
            .filter_map(SecurityTelemetryRecord::from_tsv_line)
            .collect();
        if records.len() > TELEMETRY_MAX_RECORDS {
            let start = records.len() - TELEMETRY_MAX_RECORDS;
            records = records.split_off(start);
        }
        Self { records }
    }

    pub fn append(root: &Path, rec: &SecurityTelemetryRecord) -> Result<(), String> {
        let dir = root.join(STATE_DIR_NAME);
        fs::create_dir_all(&dir).map_err(|e| format!("시계열 디렉토리 생성 실패: {e}"))?;
        let path = dir.join(TELEMETRY_FILE_NAME);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("보안 시계열 파일 열기 실패: {e}"))?;
        file.write_all(rec.to_tsv_line().as_bytes())
            .map_err(|e| format!("보안 시계열 기록 실패: {e}"))
    }
}

/// 시계열 이상 탐지 추세 리포트
#[derive(Debug, Clone)]
pub struct SecurityTrendReport {
    pub total_runs: usize,
    pub mean_errors_x100: i64,
    pub latest_errors: usize,
    pub latest_warnings: usize,
    pub latest_changed_files: usize,
    pub latest_high_entropy_files: usize,
    pub latest_duration_ms: u64,
    pub threat_zscore_x100: i64,
    pub change_zscore_x100: i64,
    pub threat_spike_detected: bool,
    pub ransomware_spike_detected: bool,
    pub summary_note: String,
}

/// EMA 기반 위험 파일 핫스팟 항목
#[derive(Debug, Clone)]
pub struct SecurityHotspot {
    pub rel_path: String,
    pub ema_risk_x1000: u64,
    pub hit_runs: usize,
}

/// 시계열 Z-Score 분석으로 위협 급증 및 랜섬웨어 의심(대량 변경 + 고엔트로피) 이상 탐지
pub fn analyze_security_trend(records: &[SecurityTelemetryRecord]) -> SecurityTrendReport {
    let total_runs = records.len();
    let Some(latest) = records.last() else {
        return SecurityTrendReport {
            total_runs: 0,
            mean_errors_x100: 0,
            latest_errors: 0,
            latest_warnings: 0,
            latest_changed_files: 0,
            latest_high_entropy_files: 0,
            latest_duration_ms: 0,
            threat_zscore_x100: 0,
            change_zscore_x100: 0,
            threat_spike_detected: false,
            ransomware_spike_detected: false,
            summary_note: "아직 누적된 보안 시계열 이력이 없습니다.".to_string(),
        };
    };

    if total_runs < DRIFT_MIN_RUNS {
        return SecurityTrendReport {
            total_runs,
            mean_errors_x100: (latest.error_count as i64) * 100,
            latest_errors: latest.error_count,
            latest_warnings: latest.warning_count,
            latest_changed_files: latest.changed_files,
            latest_high_entropy_files: latest.high_entropy_files,
            latest_duration_ms: latest.duration_ms,
            threat_zscore_x100: 0,
            change_zscore_x100: 0,
            threat_spike_detected: false,
            ransomware_spike_detected: latest.high_entropy_files >= 5 && latest.changed_files >= 5,
            summary_note: format!(
                "기준선 학습 중 ({total_runs}/{DRIFT_MIN_RUNS}회 누적) — 최근 오류 {}건, 고엔트로피 {}건",
                latest.error_count, latest.high_entropy_files
            ),
        };
    }

    let prev = &records[..total_runs - 1];
    let err_series: Vec<f64> = prev
        .iter()
        .map(|r| (r.error_count * 2 + r.warning_count) as f64)
        .collect();
    let latest_threat_score = (latest.error_count * 2 + latest.warning_count) as f64;
    let (mean_err, z_err) = compute_mean_and_zscore(&err_series, latest_threat_score);

    let chg_series: Vec<f64> = prev
        .iter()
        .map(|r| (r.changed_files + r.high_entropy_files * 3) as f64)
        .collect();
    let latest_chg_score = (latest.changed_files + latest.high_entropy_files * 3) as f64;
    let (_, z_chg) = compute_mean_and_zscore(&chg_series, latest_chg_score);

    let threat_zscore_x100 = (z_err * 100.0).round() as i64;
    let change_zscore_x100 = (z_chg * 100.0).round() as i64;

    let threat_spike_detected =
        threat_zscore_x100 >= ANOMALY_ZSCORE_X100 && latest.error_count > 0;
    let ransomware_spike_detected = (change_zscore_x100 >= ANOMALY_ZSCORE_X100
        && latest.high_entropy_files > 0)
        || (latest.high_entropy_files >= 5 && latest.changed_files >= 5);

    let summary_note = if ransomware_spike_detected {
        format!(
            "[경보] 랜섬웨어 의심 급증 감지! 변경 {}개 · 고엔트로피 {}개 (Z={:.2}σ)",
            latest.changed_files,
            latest.high_entropy_files,
            change_zscore_x100 as f64 / 100.0
        )
    } else if threat_spike_detected {
        format!(
            "[경보] 보안 위협 급증 감지! 오류 {}건 · 경고 {}건 (Z={:.2}σ)",
            latest.error_count,
            latest.warning_count,
            threat_zscore_x100 as f64 / 100.0
        )
    } else {
        format!(
            "정상 안정 추세 (누적 {}회 · 위협 Z={:.2}σ · 변경 Z={:.2}σ)",
            total_runs,
            threat_zscore_x100 as f64 / 100.0,
            change_zscore_x100 as f64 / 100.0
        )
    };

    SecurityTrendReport {
        total_runs,
        mean_errors_x100: (mean_err * 100.0).round() as i64,
        latest_errors: latest.error_count,
        latest_warnings: latest.warning_count,
        latest_changed_files: latest.changed_files,
        latest_high_entropy_files: latest.high_entropy_files,
        latest_duration_ms: latest.duration_ms,
        threat_zscore_x100,
        change_zscore_x100,
        threat_spike_detected,
        ransomware_spike_detected,
        summary_note,
    }
}

/// EMA(지수이동평균) 기반 반복 보안 위협 파일 핫스팟 TOP-K 산출
pub fn compute_security_hotspots(
    records: &[SecurityTelemetryRecord],
    top_k: usize,
) -> Vec<SecurityHotspot> {
    let mut ema: HashMap<String, u64> = HashMap::new();
    let mut hits: HashMap<String, usize> = HashMap::new();

    for rec in records {
        // 기존 항목 감쇠 (1 - alpha)
        for val in ema.values_mut() {
            *val = (*val * (EMA_ALPHA_DEN - EMA_ALPHA_NUM)) / EMA_ALPHA_DEN;
        }
        // 이번 실행에서 위협이 탐지된 파일에 alpha * 1000 가중치 반영
        for f in &rec.threat_files {
            let entry = ema.entry(f.clone()).or_insert(0);
            *entry += (EMA_ALPHA_NUM * 1000) / EMA_ALPHA_DEN;
            *hits.entry(f.clone()).or_insert(0) += 1;
        }
    }

    let mut list: Vec<SecurityHotspot> = ema
        .into_iter()
        .filter(|(_, risk)| *risk > 0)
        .map(|(rel_path, ema_risk_x1000)| SecurityHotspot {
            hit_runs: hits.get(&rel_path).copied().unwrap_or(0),
            rel_path,
            ema_risk_x1000,
        })
        .collect();
    list.sort_by(|a, b| {
        b.ema_risk_x1000
            .cmp(&a.ema_risk_x1000)
            .then_with(|| b.hit_runs.cmp(&a.hit_runs))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    list.truncate(top_k);
    list
}

fn compute_mean_and_zscore(series: &[f64], latest: f64) -> (f64, f64) {
    if series.is_empty() {
        return (0.0, 0.0);
    }
    let n = series.len() as f64;
    let mean = series.iter().sum::<f64>() / n;
    let var = series.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n;
    let std = var.sqrt();
    if std < 1e-6 {
        if latest > mean + 0.5 {
            (mean, 3.0)
        } else {
            (mean, 0.0)
        }
    } else {
        (mean, (latest - mean) / std)
    }
}

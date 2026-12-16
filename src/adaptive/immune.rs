//! 자기 개선 면역 엔진 (Self-Improving Adaptive Immune System)
//! - 시계열 추세에 따라 감시 태세(`Calm` / `Elevated` / `Lockdown`) 자동 승격·완화
//! - 반복 오탐(WARN/INFO 한정) 자동 보정 제안/적용 (치명적 ERROR 규칙은 영구 하드락 보호)
//! - EMA 위험 파일 Fail-Fast 우선 스캔 정렬

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::adaptive::timeseries::{
    analyze_security_trend, compute_security_hotspots, SecurityTelemetryRecord,
};
use crate::config::{
    IMMUNE_MIN_ALLOW_COUNT, IMMUNE_RULES_FILE_NAME, PROTECTED_CRITICAL_RULES, STATE_DIR_NAME,
};
use crate::scanner::DiscoveredFile;

/// 자가 진화 보안 면역 태세 (시계열 이상 탐지 연동)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImmunePosture {
    Calm,
    Elevated,
    Lockdown,
}

impl ImmunePosture {
    pub fn as_str(&self) -> &'static str {
        match self {
            ImmunePosture::Calm => "CALM",
            ImmunePosture::Elevated => "ELEVATED",
            ImmunePosture::Lockdown => "LOCKDOWN",
        }
    }

    pub fn recommended_watch_interval_sec(&self) -> u64 {
        match self {
            ImmunePosture::Calm => 10,
            ImmunePosture::Elevated => 4,
            ImmunePosture::Lockdown => 1,
        }
    }
}

/// 학습된 자기 개선 면역 정책 (`.synapse-security/immune_rules.toml`)
#[derive(Debug, Default, Clone)]
pub struct ImmunePolicy {
    pub muted_warn_rules: Vec<String>,
    pub trusted_paths: Vec<String>,
}

/// 자기 개선 면역 보정 분석 결과
#[derive(Debug, Clone)]
pub struct ImmuneCalibrationReport {
    pub posture: ImmunePosture,
    pub recommended_interval_sec: u64,
    pub suggested_mute_rules: Vec<(String, usize)>,
    pub blocked_critical_rules: Vec<String>,
    pub prioritized_hotspots: Vec<String>,
    pub saved_path: Option<String>,
}

impl ImmunePolicy {
    pub fn load(root: &Path) -> Self {
        let path = root.join(STATE_DIR_NAME).join(IMMUNE_RULES_FILE_NAME);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut policy = Self::default();
        for raw in text.lines() {
            let line = raw.trim();
            if let Some(rest) = line.strip_prefix("muted_warn_rules") {
                if let Some((_, val)) = rest.split_once('=') {
                    policy.muted_warn_rules = parse_toml_str_array(val)
                        .into_iter()
                        .filter(|r| !is_protected_rule(r))
                        .collect();
                }
            } else if let Some(rest) = line.strip_prefix("trusted_paths") {
                if let Some((_, val)) = rest.split_once('=') {
                    policy.trusted_paths = parse_toml_str_array(val);
                }
            }
        }
        policy
    }

    pub fn save(&self, root: &Path) -> Result<String, String> {
        let dir = root.join(STATE_DIR_NAME);
        fs::create_dir_all(&dir).map_err(|e| format!("면역 정책 디렉토리 생성 실패: {e}"))?;
        let path = dir.join(IMMUNE_RULES_FILE_NAME);
        let safe_rules: Vec<String> = self
            .muted_warn_rules
            .iter()
            .filter(|r| !is_protected_rule(r))
            .map(|r| format!("\"{r}\""))
            .collect();
        let paths: Vec<String> = self
            .trusted_paths
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect();
        let body = format!(
            "# Synapse Security 자기 개선 면역 정책 (자동 생성)\n\
             # 치명 보안 규칙(SEC001/002/003, BIN-SIGN-002, TS-RANSOM-001 등)은 영구 하드락 보호됨\n\
             muted_warn_rules = [{}]\n\
             trusted_paths = [{}]\n",
            safe_rules.join(", "),
            paths.join(", ")
        );
        fs::write(&path, body).map_err(|e| format!("면역 정책 저장 실패: {e}"))?;
        Ok(path.display().to_string())
    }
}

pub fn is_protected_rule(rule_id: &str) -> bool {
    PROTECTED_CRITICAL_RULES.iter().any(|&p| p == rule_id)
}

/// 시계열 이력을 바탕으로 현재 면역 태세(`Calm`/`Elevated`/`Lockdown`) 자동 산출
pub fn evaluate_immune_posture(records: &[SecurityTelemetryRecord]) -> ImmunePosture {
    let trend = analyze_security_trend(records);
    if trend.ransomware_spike_detected {
        ImmunePosture::Lockdown
    } else if trend.threat_spike_detected || trend.latest_errors > 0 {
        ImmunePosture::Elevated
    } else {
        ImmunePosture::Calm
    }
}

/// 시계열 EMA 핫스팟 기반으로 위험 파일을 스캔 큐 최상단으로 우선 배치 (Fail-Fast)
pub fn prioritize_files_by_immune_risk(
    files: &mut [DiscoveredFile],
    records: &[SecurityTelemetryRecord],
) {
    if records.is_empty() || files.len() <= 1 {
        return;
    }
    let hotspots = compute_security_hotspots(records, 64);
    let risk_map: HashMap<&str, u64> = hotspots
        .iter()
        .map(|h| (h.rel_path.as_str(), h.ema_risk_x1000))
        .collect();
    files.sort_by(|a, b| {
        let ra = risk_map.get(a.rel_path.as_str()).copied().unwrap_or(0);
        let rb = risk_map.get(b.rel_path.as_str()).copied().unwrap_or(0);
        rb.cmp(&ra).then_with(|| a.rel_path.cmp(&b.rel_path))
    });
}

/// 시계열 누적 오탐 기록을 분석해 안전한 WARN 규칙만 자동 보정 제안/적용
pub fn calibrate_immune_policy(
    root: &Path,
    records: &[SecurityTelemetryRecord],
    apply: bool,
) -> Result<ImmuneCalibrationReport, String> {
    let posture = evaluate_immune_posture(records);
    let mut allow_counts: HashMap<String, usize> = HashMap::new();
    for rec in records {
        for r in &rec.allowed_rules {
            *allow_counts.entry(r.clone()).or_insert(0) += 1;
        }
    }

    let mut suggested_mute_rules = Vec::new();
    let mut blocked_critical_rules = Vec::new();
    for (rule, cnt) in allow_counts {
        if cnt >= IMMUNE_MIN_ALLOW_COUNT {
            if is_protected_rule(&rule) {
                blocked_critical_rules.push(rule);
            } else {
                suggested_mute_rules.push((rule, cnt));
            }
        }
    }
    suggested_mute_rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    blocked_critical_rules.sort();

    let prioritized_hotspots: Vec<String> = compute_security_hotspots(records, 5)
        .into_iter()
        .map(|h| h.rel_path)
        .collect();

    let saved_path = if apply && !suggested_mute_rules.is_empty() {
        let mut policy = ImmunePolicy::load(root);
        for (r, _) in &suggested_mute_rules {
            if !policy.muted_warn_rules.contains(r) {
                policy.muted_warn_rules.push(r.clone());
            }
        }
        Some(policy.save(root)?)
    } else {
        None
    };

    Ok(ImmuneCalibrationReport {
        posture,
        recommended_interval_sec: posture.recommended_watch_interval_sec(),
        suggested_mute_rules,
        blocked_critical_rules,
        prioritized_hotspots,
        saved_path,
    })
}

fn parse_toml_str_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed
        .split(',')
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

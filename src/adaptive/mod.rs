//! 시계열 이상 탐지 및 자기 개선 면역 엔진 모듈

pub mod immune;
pub mod timeseries;

pub use immune::{
    calibrate_immune_policy, evaluate_immune_posture, is_protected_rule,
    prioritize_files_by_immune_risk, ImmuneCalibrationReport, ImmunePolicy, ImmunePosture,
};
pub use timeseries::{
    analyze_security_trend, compute_security_hotspots, SecurityHotspot, SecurityTelemetryRecord,
    SecurityTimeSeriesStore, SecurityTrendReport,
};

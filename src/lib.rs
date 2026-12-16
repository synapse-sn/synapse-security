//! Synapse Security (`synapse_security`) 공개 라이브러리 크레이트
//! - 외부 크레이트 0개 (100% 순수 Rust `std`)
//! - 정적 보안 감사(시크릿 · SQLi · XSS · 위험 실행 · 약한 암호화 · 랜섬웨어 고엔트로피) + PE Authenticode 검사
//! - RFC 8032 Ed25519 · RFC 2104 HMAC-SHA256 · SHA-512 · 워크스페이스 머클 루트 증명서 서명/검증
//! - 시계열 이상 탐지(Z-Score · EMA 핫스팟) · 자기 개선 면역 엔진 · 안전 격리소(Quarantine) · 실시간 감시(Watch)

pub mod adaptive;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod entropy;
pub mod kernel_watch;
pub mod pool;
pub mod quarantine;
pub mod scanner;
pub mod watch;

use std::path::Path;
use std::time::Instant;

pub use adaptive::{
    analyze_security_trend, calibrate_immune_policy, compute_security_hotspots,
    evaluate_immune_posture, is_protected_rule, ImmuneCalibrationReport, ImmunePolicy,
    ImmunePosture, SecurityHotspot, SecurityTelemetryRecord, SecurityTimeSeriesStore,
    SecurityTrendReport,
};
pub use crypto::{
    compute_merkle_root_from_leaves, compute_workspace_merkle_root, default_attestation_path,
    ed25519_keypair_from_seed, generate_ed25519_keypair, hex_decode, hex_encode, hmac_sha256_hex,
    sha256_hex, sha256_raw, sha512, sign_ed25519, sign_ed25519_with_keypair,
    sign_workspace_ed25519, sign_workspace_hmac, verify_ed25519, verify_hmac_sha256,
    verify_workspace_attestation, AttestationVerifyResult, Ed25519Keypair, SecurityAttestation,
    SignatureAlgorithm,
};
pub use entropy::{is_suspicious_high_entropy, shannon_entropy_x100};
pub use kernel_watch::{
    start_kernel_watch, KernelBatchEvent, KernelWatchConfig, KernelWatchHandle,
};
pub use quarantine::{
    is_quarantine_protected_path, list_quarantined, quarantine_file, resolve_state_root,
    restore_quarantined, should_auto_quarantine, QuarantinedEntry,
};
pub use scanner::{SecurityFinding, Severity};
pub use watch::{
    list_available_drives, resolve_all_drives_state_root, run_drive_watch_pulse, run_watch_pulse,
    DriveWatchCache, FileStamp, WatchOptions, WatchPulseReport,
};

#[derive(Debug, Clone)]
pub struct SecurityReport {
    pub total_files: usize,
    pub duration_ms: u64,
    pub findings: Vec<SecurityFinding>,
}

impl SecurityReport {
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }
}

pub struct SecurityEngine {
    pub threads: usize,
    pub strict: bool,
    pub extra_ignores: Vec<String>,
}

impl Default for SecurityEngine {
    fn default() -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            threads,
            strict: false,
            extra_ignores: Vec::new(),
        }
    }
}

impl SecurityEngine {
    pub fn scan_path(&self, target: impl AsRef<Path>) -> Result<SecurityReport, String> {
        let t0 = Instant::now();
        let (total_files, mut findings) =
            scanner::scan_workspace(target.as_ref(), &self.extra_ignores, self.threads)?;
        if self.strict {
            for f in &mut findings {
                if f.severity == Severity::Warning {
                    f.severity = Severity::Error;
                }
            }
        }
        Ok(SecurityReport {
            total_files,
            duration_ms: t0.elapsed().as_millis() as u64,
            findings,
        })
    }
}

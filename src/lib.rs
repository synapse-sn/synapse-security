//! Synapse Security (`synapse_security`) 공개 라이브러리 크레이트
//! - 외부 크레이트 0개 (100% 순수 Rust `std`)
//! - 정적 보안 감사(시크릿 · SQLi · XSS · 위험 실행 · 약한 암호화) + PE Authenticode 검사
//! - RFC 8032 Ed25519 · RFC 2104 HMAC-SHA256 · SHA-512 · 워크스페이스 머클 루트 증명서 서명/검증

pub mod cli;
pub mod config;
pub mod crypto;
pub mod pool;
pub mod scanner;

use std::path::Path;
use std::time::Instant;

pub use crypto::{
    compute_merkle_root_from_leaves, compute_workspace_merkle_root, default_attestation_path,
    ed25519_keypair_from_seed, generate_ed25519_keypair, hex_decode, hex_encode, hmac_sha256_hex,
    sha256_hex, sha256_raw, sha512, sign_ed25519, sign_ed25519_with_keypair,
    sign_workspace_ed25519, sign_workspace_hmac, verify_ed25519, verify_hmac_sha256,
    verify_workspace_attestation, AttestationVerifyResult, Ed25519Keypair, SecurityAttestation,
    SignatureAlgorithm,
};
pub use scanner::{SecurityFinding, Severity};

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

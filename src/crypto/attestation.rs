//! 워크스페이스 보안 증명서(Security Attestation) 머클 루트 서명 · 위변조 검증
//! - P0 보안 하드닝 반영: Ed25519 검증 시 신뢰된 외부 공개키(`--pub`) 핀닝 기본 강제

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{ATTESTATION_FILE_NAME, STATE_DIR_NAME};
use crate::crypto::ed25519;
use crate::crypto::sha256::{sha256_hex, sha256_raw};
use crate::crypto::sha512::{hex_decode, hex_encode, hmac_sha256_hex, verify_hmac_sha256};
use crate::pool;
use crate::scanner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Ed25519,
    HmacSha256,
}

impl SignatureAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureAlgorithm::Ed25519 => "ed25519",
            SignatureAlgorithm::HmacSha256 => "hmac-sha256",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ed25519" => Some(SignatureAlgorithm::Ed25519),
            "hmac-sha256" => Some(SignatureAlgorithm::HmacSha256),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecurityAttestation {
    pub version: String,
    pub timestamp_sec: u64,
    pub total_files: usize,
    pub finding_errors: usize,
    pub finding_warnings: usize,
    pub merkle_root: String,
    pub algorithm: SignatureAlgorithm,
    pub public_key_hex: Option<String>,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct AttestationVerifyResult {
    pub valid: bool,
    pub signature_valid: bool,
    pub merkle_matched: bool,
    pub expected_merkle_root: String,
    pub actual_merkle_root: String,
    pub message: String,
}

impl SecurityAttestation {
    pub fn canonical_payload(&self) -> String {
        format!(
            "SYNAPSE-SEC-ATTEST-V1\nversion={}\ntimestamp={}\ntotal_files={}\nerrors={}\nwarnings={}\nmerkle_root={}\nalgorithm={}\n",
            self.version,
            self.timestamp_sec,
            self.total_files,
            self.finding_errors,
            self.finding_warnings,
            self.merkle_root,
            self.algorithm.as_str(),
        )
    }

    pub fn to_json(&self) -> String {
        let pk_json = match &self.public_key_hex {
            Some(pk) => format!("\"{pk}\""),
            None => "null".to_string(),
        };
        format!(
            "{{\n  \"version\": \"{}\",\n  \"timestampSec\": {},\n  \"totalFiles\": {},\n  \"errorCount\": {},\n  \"warningCount\": {},\n  \"merkleRoot\": \"{}\",\n  \"algorithm\": \"{}\",\n  \"publicKey\": {},\n  \"signature\": \"{}\"\n}}\n",
            self.version,
            self.timestamp_sec,
            self.total_files,
            self.finding_errors,
            self.finding_warnings,
            self.merkle_root,
            self.algorithm.as_str(),
            pk_json,
            self.signature_hex
        )
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let version = extract_json_str(text, "version")
            .ok_or_else(|| "증명서 JSON에서 version 필드를 찾을 수 없습니다.".to_string())?;
        let timestamp_sec = extract_json_u64(text, "timestampSec")
            .ok_or_else(|| "증명서 JSON에서 timestampSec 필드를 찾을 수 없습니다.".to_string())?;
        let total_files = extract_json_u64(text, "totalFiles")
            .ok_or_else(|| "증명서 JSON에서 totalFiles 필드를 찾을 수 없습니다.".to_string())? as usize;
        let finding_errors = extract_json_u64(text, "errorCount")
            .ok_or_else(|| "증명서 JSON에서 errorCount 필드를 찾을 수 없습니다.".to_string())? as usize;
        let finding_warnings = extract_json_u64(text, "warningCount")
            .ok_or_else(|| "증명서 JSON에서 warningCount 필드를 찾을 수 없습니다.".to_string())? as usize;
        let merkle_root = extract_json_str(text, "merkleRoot")
            .ok_or_else(|| "증명서 JSON에서 merkleRoot 필드를 찾을 수 없습니다.".to_string())?;
        let alg_str = extract_json_str(text, "algorithm")
            .ok_or_else(|| "증명서 JSON에서 algorithm 필드를 찾을 수 없습니다.".to_string())?;
        let algorithm = SignatureAlgorithm::parse(&alg_str)
            .ok_or_else(|| format!("지원하지 않는 서명 알고리즘입니다: {alg_str}"))?;
        let public_key_hex = extract_json_str(text, "publicKey");
        let signature_hex = extract_json_str(text, "signature")
            .ok_or_else(|| "증명서 JSON에서 signature 필드를 찾을 수 없습니다.".to_string())?;

        Ok(Self {
            version,
            timestamp_sec,
            total_files,
            finding_errors,
            finding_warnings,
            merkle_root,
            algorithm,
            public_key_hex,
            signature_hex,
        })
    }
}

pub fn compute_workspace_merkle_root(
    target: &Path,
    extra_ignores: &[String],
    threads: usize,
) -> Result<(String, usize), String> {
    let files = scanner::discover_files(target, extra_ignores)?;
    let count = files.len();
    let leaves: Vec<[u8; 32]> = pool::parallel_map(&files, threads, |f| {
        let bytes = fs::read(&f.path).unwrap_or_default();
        let file_hash = sha256_hex(&bytes);
        let preimage = format!("LEAF:{}:{file_hash}", f.rel_path);
        sha256_raw(preimage.as_bytes())
    });
    Ok((compute_merkle_root_from_leaves(&leaves), count))
}

pub fn compute_merkle_root_from_leaves(leaves: &[[u8; 32]]) -> String {
    if leaves.is_empty() {
        return hex_encode(&sha256_raw(b"EMPTY-MERKLE-ROOT"));
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() { level[i + 1] } else { left };
            let mut combined = [0u8; 65];
            combined[0] = 0x01;
            combined[1..33].copy_from_slice(&left);
            combined[33..65].copy_from_slice(&right);
            next.push(sha256_raw(&combined));
            i += 2;
        }
        level = next;
    }
    hex_encode(&level[0])
}

pub fn sign_workspace_ed25519(
    target: &Path,
    finding_errors: usize,
    finding_warnings: usize,
    extra_ignores: &[String],
    threads: usize,
    seed: &[u8; 32],
) -> Result<SecurityAttestation, String> {
    let (merkle_root, total_files) = compute_workspace_merkle_root(target, extra_ignores, threads)?;
    let kp = ed25519::keypair_from_seed(*seed);
    let mut att = SecurityAttestation {
        version: "0.1.0".to_string(),
        timestamp_sec: now_unix_sec(),
        total_files,
        finding_errors,
        finding_warnings,
        merkle_root,
        algorithm: SignatureAlgorithm::Ed25519,
        public_key_hex: Some(hex_encode(&kp.public_key)),
        signature_hex: String::new(),
    };
    let payload = att.canonical_payload();
    let sig = ed25519::sign_with_keypair(&kp, payload.as_bytes());
    att.signature_hex = hex_encode(&sig);
    Ok(att)
}

pub fn sign_workspace_hmac(
    target: &Path,
    finding_errors: usize,
    finding_warnings: usize,
    extra_ignores: &[String],
    threads: usize,
    secret: &[u8],
) -> Result<SecurityAttestation, String> {
    let (merkle_root, total_files) = compute_workspace_merkle_root(target, extra_ignores, threads)?;
    let mut att = SecurityAttestation {
        version: "0.1.0".to_string(),
        timestamp_sec: now_unix_sec(),
        total_files,
        finding_errors,
        finding_warnings,
        merkle_root,
        algorithm: SignatureAlgorithm::HmacSha256,
        public_key_hex: None,
        signature_hex: String::new(),
    };
    let payload = att.canonical_payload();
    att.signature_hex = hmac_sha256_hex(secret, payload.as_bytes());
    Ok(att)
}

/// 증명서 서명 진위 + 워크스페이스 머클 루트 무결성 동시 검증
/// - `allow_embedded_pubkey == false` (기본값): Ed25519 검증 시 반드시 신뢰된 외부 `pinned_pub` 필요
pub fn verify_workspace_attestation(
    target: &Path,
    extra_ignores: &[String],
    threads: usize,
    att: &SecurityAttestation,
    pinned_pub: Option<&[u8; 32]>,
    allow_embedded_pubkey: bool,
    hmac_secret: Option<&[u8]>,
) -> Result<AttestationVerifyResult, String> {
    let payload = att.canonical_payload();
    let signature_valid = match att.algorithm {
        SignatureAlgorithm::Ed25519 => {
            let pk_bytes: [u8; 32] = if let Some(pk) = pinned_pub {
                *pk
            } else if allow_embedded_pubkey {
                let pk_hex = att
                    .public_key_hex
                    .as_deref()
                    .ok_or_else(|| "증명서에 내장 공개키가 없습니다.".to_string())?;
                hex_decode(pk_hex)?
                    .try_into()
                    .map_err(|_| "Ed25519 공개키 길이가 32바이트가 아닙니다.".to_string())?
            } else {
                return Err(
                    "[SIG-PIN-001] 보안 정책상 Ed25519 검증에는 신뢰된 공개키(--pub)가 필수입니다. (테스트용 내장키 허용: --allow-embedded-pubkey)"
                        .to_string(),
                );
            };
            let sig_arr: [u8; 64] = hex_decode(&att.signature_hex)?
                .try_into()
                .map_err(|_| "Ed25519 서명 길이가 64바이트가 아닙니다.".to_string())?;
            ed25519::verify(&pk_bytes, payload.as_bytes(), &sig_arr)
        }
        SignatureAlgorithm::HmacSha256 => {
            let secret = hmac_secret
                .ok_or_else(|| "HMAC-SHA256 검증에는 비밀키(--hmac-secret 또는 SYNAPSE_HMAC_SECRET)가 필요합니다.".to_string())?;
            verify_hmac_sha256(secret, payload.as_bytes(), &att.signature_hex)
        }
    };

    let (actual_merkle_root, _) = compute_workspace_merkle_root(target, extra_ignores, threads)?;
    let merkle_matched = actual_merkle_root == att.merkle_root;
    let valid = signature_valid && merkle_matched;
    let message = if valid {
        "암호화 서명 및 워크스페이스 머클 루트 무결성 검증 통과".to_string()
    } else if !signature_valid {
        "[SIG-INVALID-001] 암호화 서명이 유효하지 않거나 증명서가 위변조되었습니다.".to_string()
    } else {
        "[SIG-TAMPER-001] 서명은 유효하나, 서명 이후 워크스페이스 파일이 변경되었습니다 (머클 루트 불일치).".to_string()
    };

    Ok(AttestationVerifyResult {
        valid,
        signature_valid,
        merkle_matched,
        expected_merkle_root: att.merkle_root.clone(),
        actual_merkle_root,
        message,
    })
}

pub fn default_attestation_path(root: &Path) -> PathBuf {
    root.join(STATE_DIR_NAME).join(ATTESTATION_FILE_NAME)
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn extract_json_str(text: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = text.find(&pat)?;
    let rest = &text[pos + pat.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    if val.starts_with("null") {
        return None;
    }
    let val = val.strip_prefix('"')?;
    let end = val.find('"')?;
    Some(val[..end].to_string())
}

fn extract_json_u64(text: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let pos = text.find(&pat)?;
    let rest = &text[pos + pat.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    let num: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse::<u64>().ok()
}

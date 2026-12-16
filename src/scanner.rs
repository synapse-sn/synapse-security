//! 전 언어 통합 정적 보안 감사 스캐너 + Windows PE Authenticode 서명 테이블 검증기

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::adaptive::{
    prioritize_files_by_immune_risk, ImmunePolicy, SecurityTimeSeriesStore,
};
use crate::config::{
    DEFAULT_IGNORE_DIRS, DRIVE_IGNORE_DIRS_LOWER, DRIVE_MAX_FILES_PER_PULSE,
    MAX_BINARY_HEADER_BYTES, MAX_SOURCE_FILE_BYTES,
};
use crate::entropy::is_suspicious_high_entropy;
use crate::pool;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info = 1,
    Warning = 2,
    Error = 3,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecurityFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub file: PathBuf,
    pub line: usize,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub rel_path: String,
    pub ext: String,
    pub is_binary: bool,
}

/// 보안 감사 및 머클 루트 대상 파일 수집
pub fn discover_files(root: &Path, extra_ignores: &[String]) -> Result<Vec<DiscoveredFile>, String> {
    discover_files_bounded(root, extra_ignores, DRIVE_MAX_FILES_PER_PULSE)
}

/// 상한 파일 수 제한을 적용한 보안 감사 대상 파일 수집 (드라이브 전체 스캔 안전장치)
pub fn discover_files_bounded(
    root: &Path,
    extra_ignores: &[String],
    max_files: usize,
) -> Result<Vec<DiscoveredFile>, String> {
    if !root.exists() {
        return Err(format!("대상 경로를 찾을 수 없습니다: {}", root.display()));
    }
    let mut out = Vec::new();
    if root.is_file() {
        if let Some(df) = classify_file(root, root) {
            out.push(df);
        }
        return Ok(out);
    }
    walk_recursive(root, root, extra_ignores, max_files, &mut out);
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

fn walk_recursive(
    base: &Path,
    cur: &Path,
    extra_ignores: &[String],
    max_files: usize,
    out: &mut Vec<DiscoveredFile>,
) {
    if out.len() >= max_files {
        return;
    }
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= max_files {
            return;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let name_lower = name.to_ascii_lowercase();
        let rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if ft.is_dir() {
            if DEFAULT_IGNORE_DIRS.contains(&name.as_str())
                || DRIVE_IGNORE_DIRS_LOWER.contains(&name_lower.as_str())
                || extra_ignores.iter().any(|p| p == &name || p == &rel)
            {
                continue;
            }
            walk_recursive(base, &path, extra_ignores, max_files, out);
        } else if ft.is_file() {
            if extra_ignores.iter().any(|p| p == &name || p == &rel) {
                continue;
            }
            if let Some(df) = classify_file(base, &path) {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if !df.is_binary && size > MAX_SOURCE_FILE_BYTES {
                    continue;
                }
                out.push(df);
            }
        }
    }
}

/// 커널 실시간 감시 이벤트용 초경량 무시 경로 판정 (< 0.01ms, 디스크 I/O 없음)
/// - 감시 기준 루트(`base`) 기준 상대 경로 컴포넌트만 검사하여, 사용자가 직접 지정한 폴더는 무시하지 않음
pub fn is_ignored_watch_path(base: &Path, path: &Path) -> bool {
    let rel = path.strip_prefix(base).unwrap_or(path);
    for comp in rel.components() {
        let name = comp.as_os_str().to_string_lossy();
        let lower = name.to_ascii_lowercase();
        if DEFAULT_IGNORE_DIRS.contains(&name.as_ref())
            || DRIVE_IGNORE_DIRS_LOWER.contains(&lower.as_str())
            || lower == "synapsesecurity"
        {
            return true;
        }
    }
    false
}

/// 단일 파일 경로를 보안 스캔 대상(`DiscoveredFile`)으로 즉시 분류
pub fn classify_single_path(base: &Path, path: &Path) -> Option<DiscoveredFile> {
    if is_ignored_watch_path(base, path) {
        return None;
    }
    let df = classify_file(base, path)?;
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if !df.is_binary && size > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    Some(df)
}

fn classify_file(base: &Path, path: &Path) -> Option<DiscoveredFile> {
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_binary = matches!(ext.as_str(), "dll" | "exe" | "so" | "dylib");
    let is_source = matches!(
        ext.as_str(),
        "rs" | "svelte"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "java"
            | "c"
            | "cc"
            | "cpp"
            | "cxx"
            | "h"
            | "hh"
            | "hpp"
            | "cs"
            | "go"
            | "py"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "nsi"
            | "nsh"
            | "syn"
            | "env"
    );
    if !is_binary && !is_source {
        return None;
    }
    let rel = path
        .strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    Some(DiscoveredFile {
        path: path.to_path_buf(),
        rel_path: rel,
        ext,
        is_binary,
    })
}

/// 단일 파일 정밀 보안 감사 (증분 0-Read 드라이브 감시 엔진용)
pub fn scan_single_file(file: &DiscoveredFile, immune_policy: &ImmunePolicy) -> Vec<SecurityFinding> {
    if immune_policy.trusted_paths.iter().any(|tp| tp == &file.rel_path) {
        return Vec::new();
    }
    let raw_findings = if file.is_binary {
        scan_binary_authenticode(file)
    } else {
        scan_source_security(file)
    };
    raw_findings
        .into_iter()
        .filter(|finding| {
            // ERROR는 면역 정책으로도 절대 완화 불가 (치명 규칙 영구 하드락)
            if finding.severity == Severity::Error {
                true
            } else {
                !immune_policy
                    .muted_warn_rules
                    .iter()
                    .any(|r| r == &finding.rule_id)
            }
        })
        .collect()
}

/// 멀티스레드 병렬 보안 감사 실행 (시계열 EMA 우선 정렬 + 자기개선 면역 정책 + 고엔트로피 랜섬웨어 탐지)
pub fn scan_workspace(
    target: &Path,
    extra_ignores: &[String],
    threads: usize,
) -> Result<(usize, Vec<SecurityFinding>), String> {
    let root = if target.is_file() {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        target.to_path_buf()
    };
    let state_root = crate::quarantine::resolve_state_root(&root);
    let mut files = discover_files(target, extra_ignores)?;
    let ts_store = SecurityTimeSeriesStore::load(&state_root);
    prioritize_files_by_immune_risk(&mut files, &ts_store.records);
    let immune_policy = ImmunePolicy::load(&state_root);

    let total = files.len();
    let per_file: Vec<Vec<SecurityFinding>> = pool::parallel_map(&files, threads, |f| {
        scan_single_file(f, &immune_policy)
    });
    let mut findings: Vec<SecurityFinding> = per_file.into_iter().flatten().collect();
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    Ok((total, findings))
}

fn scan_source_security(file: &DiscoveredFile) -> Vec<SecurityFinding> {
    let Ok(raw_bytes) = fs::read(&file.path) else {
        return Vec::new();
    };
    let is_test = file.rel_path.contains("test")
        || file.rel_path.contains("spec")
        || file.rel_path.contains("fixture");
    let mut out = Vec::new();

    // SEC-ENTROPY-001: 고엔트로피 암호화/난독화 페이로드(랜섬웨어 징후) 탐지
    if !is_test {
        let (suspicious, ent_x100) = is_suspicious_high_entropy(&raw_bytes);
        if suspicious {
            out.push(SecurityFinding {
                rule_id: "SEC-ENTROPY-001".to_string(),
                severity: Severity::Warning,
                file: file.path.clone(),
                line: 1,
                message: format!(
                    "비정상적 고엔트로피({:.2} bits/byte) 파일이 감지되었습니다 (랜섬웨어 암호화 또는 난독화 페이로드 의심).",
                    ent_x100 as f64 / 100.0
                ),
                hint: Some("파일 무결성 확인 또는 필요 시 격리소(quarantine)로 이동하세요.".to_string()),
            });
        }
    }

    let Ok(content) = String::from_utf8(raw_bytes) else {
        return out;
    };

    let is_self_rule_file = file.rel_path.ends_with("scanner.rs")
        || file.rel_path.ends_with("security_rule.rs");
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
        {
            continue;
        }
        if is_test || (is_self_rule_file && trimmed.contains(".contains(")) {
            continue;
        }

        // SEC001: 하드코딩 시크릿 · API 토큰 · PEM 개인키 노출
        if has_hardcoded_secret(trimmed) {
            out.push(SecurityFinding {
                rule_id: "SEC001".to_string(),
                severity: Severity::Error,
                file: file.path.clone(),
                line: line_no,
                message: "하드코딩된 비밀키·API 토큰 또는 PEM 개인키 패턴이 감지되었습니다.".to_string(),
                hint: Some("비밀 값은 환경 변수나 별도 보안 저장소로 이동하세요.".to_string()),
            });
        }

        // SEC002: SQL Injection 문자열 결합
        if has_sqli_pattern(trimmed) {
            out.push(SecurityFinding {
                rule_id: "SEC002".to_string(),
                severity: Severity::Error,
                file: file.path.clone(),
                line: line_no,
                message: "문자열 결합/보간을 이용한 잠재적 SQL Injection 패턴이 감지되었습니다.".to_string(),
                hint: Some("파라미터 바인딩(Prepared Statement / ? / $1)을 사용하세요.".to_string()),
            });
        }

        // SEC-CRYPTO-001: 구형 충돌 취약 해시/서명 (MD5/SHA-1)
        if has_weak_crypto_hash(trimmed) {
            out.push(SecurityFinding {
                rule_id: "SEC-CRYPTO-001".to_string(),
                severity: Severity::Warning,
                file: file.path.clone(),
                line: line_no,
                message: "충돌 취약점이 있는 구형 해시/서명 알고리즘(MD5/SHA-1) 사용이 감지되었습니다.".to_string(),
                hint: Some("SHA-256 / SHA-512 또는 Ed25519·HMAC-SHA256으로 교체하세요.".to_string()),
            });
        }

        // SEC-CRYPTO-003: 취약 블록 암호 모드(ECB)
        if has_weak_cipher_mode(trimmed) {
            out.push(SecurityFinding {
                rule_id: "SEC-CRYPTO-003".to_string(),
                severity: Severity::Warning,
                file: file.path.clone(),
                line: line_no,
                message: "취약한 블록 암호 모드(ECB) 사용이 감지되었습니다.".to_string(),
                hint: Some("인증 암호화(AES-GCM 또는 ChaCha20-Poly1305)를 사용하세요.".to_string()),
            });
        }

        // 언어별 위험 실행 / XSS / C 메모리 위험
        match file.ext.as_str() {
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "svelte" => {
                if trimmed.contains("eval(") || trimmed.contains("new Function(") {
                    out.push(SecurityFinding {
                        rule_id: "SEC003".to_string(),
                        severity: Severity::Error,
                        file: file.path.clone(),
                        line: line_no,
                        message: "임의 코드 실행 위험이 있는 eval()/new Function() 호출이 감지되었습니다.".to_string(),
                        hint: None,
                    });
                }
                if trimmed.contains(".innerHTML =") || trimmed.contains("dangerouslySetInnerHTML") {
                    out.push(SecurityFinding {
                        rule_id: "SEC004".to_string(),
                        severity: Severity::Warning,
                        file: file.path.clone(),
                        line: line_no,
                        message: "XSS 취약점 위험이 있는 직접 HTML 주입(innerHTML)이 감지되었습니다.".to_string(),
                        hint: None,
                    });
                }
            }
            "py" => {
                if trimmed.contains("eval(")
                    || trimmed.contains("exec(")
                    || trimmed.contains("pickle.loads(")
                {
                    out.push(SecurityFinding {
                        rule_id: "SEC003".to_string(),
                        severity: Severity::Error,
                        file: file.path.clone(),
                        line: line_no,
                        message: "Python 임의 코드 실행 위험 함수(eval/exec/pickle.loads)가 감지되었습니다.".to_string(),
                        hint: None,
                    });
                }
            }
            "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => {
                if trimmed.contains("gets(")
                    || trimmed.contains("strcpy(")
                    || trimmed.contains("sprintf(")
                {
                    out.push(SecurityFinding {
                        rule_id: "SEC005".to_string(),
                        severity: Severity::Warning,
                        file: file.path.clone(),
                        line: line_no,
                        message: "버퍼 오버플로 위험이 있는 C 표준 함수(gets/strcpy/sprintf)가 감지되었습니다.".to_string(),
                        hint: None,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// Windows PE(.dll/.exe) Authenticode 디지털 서명 테이블(DataDirectory[4]) 검사
fn scan_binary_authenticode(file: &DiscoveredFile) -> Vec<SecurityFinding> {
    if file.ext != "dll" && file.ext != "exe" {
        return Vec::new();
    }
    let Ok(mut f) = fs::File::open(&file.path) else {
        return Vec::new();
    };
    let actual_file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut bytes = vec![0u8; MAX_BINARY_HEADER_BYTES];
    let Ok(n) = f.read(&mut bytes) else {
        return Vec::new();
    };
    bytes.truncate(n);
    if bytes.len() < 64 || !bytes.starts_with(b"MZ") {
        return Vec::new();
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off + 26 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let opt_off = pe_off + 24;
    let opt_magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    let (num_rva_off, sec_dir_off) = match opt_magic {
        0x010b => (opt_off + 92, opt_off + 128),  // PE32
        0x020b => (opt_off + 108, opt_off + 144), // PE32+
        _ => return Vec::new(),
    };
    if sec_dir_off + 8 > bytes.len() {
        return Vec::new();
    }
    let num_rva = u32::from_le_bytes([
        bytes[num_rva_off],
        bytes[num_rva_off + 1],
        bytes[num_rva_off + 2],
        bytes[num_rva_off + 3],
    ]);
    if num_rva <= 4 {
        return Vec::new();
    }
    let cert_off = u32::from_le_bytes([
        bytes[sec_dir_off],
        bytes[sec_dir_off + 1],
        bytes[sec_dir_off + 2],
        bytes[sec_dir_off + 3],
    ]) as u64;
    let cert_size = u32::from_le_bytes([
        bytes[sec_dir_off + 4],
        bytes[sec_dir_off + 5],
        bytes[sec_dir_off + 6],
        bytes[sec_dir_off + 7],
    ]) as u64;

    if cert_off == 0 && cert_size == 0 {
        vec![SecurityFinding {
            rule_id: "BIN-SIGN-001".to_string(),
            severity: Severity::Info,
            file: file.path.clone(),
            line: 1,
            message: "PE Authenticode 디지털 서명 테이블이 없는 미서명 바이너리입니다.".to_string(),
            hint: None,
        }]
    } else if cert_size < 8 || cert_off.saturating_add(cert_size) > actual_file_len {
        vec![SecurityFinding {
            rule_id: "BIN-SIGN-002".to_string(),
            severity: Severity::Error,
            file: file.path.clone(),
            line: 1,
            message: format!(
                "PE Authenticode 서명 테이블이 손상되었거나 파일 경계를 초과합니다 (offset={cert_off}, size={cert_size}, file={actual_file_len})."
            ),
            hint: Some("바이너리를 재서명하거나 무결성을 확인하세요.".to_string()),
        }]
    } else {
        Vec::new()
    }
}

fn has_hardcoded_secret(line: &str) -> bool {
    if (line.contains("-----BEGIN PRIVATE KEY-----")
        || line.contains("-----BEGIN RSA PRIVATE KEY-----")
        || line.contains("-----BEGIN EC PRIVATE KEY-----")
        || line.contains("-----BEGIN OPENSSH PRIVATE KEY-----"))
        && !line.trim_start().starts_with('"')
    {
        return true;
    }
    let prefixes: &[(&str, usize)] = &[
        ("ghp_", 16),
        ("gho_", 16),
        ("github_pat_", 16),
        ("AKIA", 12),
        ("sk-", 20),
    ];
    for &(prefix, min_tail) in prefixes {
        if let Some(pos) = line.find(prefix) {
            let rest = &line[pos + prefix.len()..];
            let len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if len >= min_tail {
                return true;
            }
        }
    }
    false
}

fn has_sqli_pattern(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    let has_verb = upper.contains("SELECT ")
        || upper.contains("DELETE FROM ")
        || upper.contains("UPDATE ")
        || upper.contains("INSERT INTO ");
    if !has_verb {
        return false;
    }
    if !(upper.contains(" WHERE ") || upper.contains(" VALUES")) {
        return false;
    }
    line.contains("${") || line.contains("\" + ") || line.contains("' + ")
}

fn has_weak_crypto_hash(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("createhash('md5')")
        || lower.contains("createhash(\"md5\")")
        || lower.contains("createhash('sha1')")
        || lower.contains("createhash(\"sha1\")")
        || lower.contains("hashlib.md5(")
        || lower.contains("hashlib.sha1(")
        || lower.contains("md5.create(")
        || lower.contains("sha1.create(")
}

fn has_weak_cipher_mode(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("AES-128-ECB") || upper.contains("AES-256-ECB") || upper.contains("AES/ECB/")
}

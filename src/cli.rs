//! Synapse Security CLI (`synapse-security.exe`)

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{
    ED25519_KEY_FILE_NAME, ED25519_PUB_FILE_NAME, ENV_HMAC_SECRET, ENV_SIGN_KEY, STATE_DIR_NAME,
};
use crate::crypto::{
    default_attestation_path, generate_ed25519_keypair, hex_decode, hex_encode,
    sign_workspace_ed25519, sign_workspace_hmac, verify_workspace_attestation, zeroize_bytes,
    SecurityAttestation,
};
use crate::SecurityEngine;

const HELP_TEXT: &str = "\
Synapse Security v0.1.0 (외부 의존성 0개 · 순수 Rust 통합 보안 감사 & Ed25519/HMAC 암호화 서명 엔진)

사용법:
  synapse-security scan [경로] [--strict] [-j]         시크릿·SQLi·취약암호화·PE Authenticode 보안 감사
  synapse-security keygen [--out <디렉토리>]            Ed25519 서명 키쌍 생성 (ed25519.key / .pub)
  synapse-security sign [경로] [--key <파일> | --hmac-secret <키>] [--out <파일>] [--allow-errors]
                                                       보안 감사 + 머클 루트 기반 암호화 증명서 서명 발급
                                                       (환경변수 SYNAPSE_SIGN_KEY / SYNAPSE_HMAC_SECRET 자동 지원)
  synapse-security verify [경로] --pub <파일> [--attestation <파일>]
                                                       서명 진위 + 워크스페이스 위변조 검증 (--pub 핀닝 강제)
  synapse-security -v | -h                             버전 / 도움말";

pub fn run_cli(args: &[String]) -> i32 {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP_TEXT}");
        return 0;
    }
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("synapse-security 0.1.0 (zero-dependency rust std)");
        return 0;
    }
    match args[0].as_str() {
        "scan" => cmd_scan(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "sign" => cmd_sign(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        _ => cmd_scan(args),
    }
}

fn cmd_scan(args: &[String]) -> i32 {
    let mut target = PathBuf::from(".");
    let mut strict = false;
    let mut json_out = false;
    for a in args {
        match a.as_str() {
            "--strict" => strict = true,
            "-j" | "--json" => json_out = true,
            other if !other.starts_with('-') => target = PathBuf::from(other),
            _ => {}
        }
    }
    let engine = SecurityEngine {
        strict,
        ..SecurityEngine::default()
    };
    match engine.scan_path(&target) {
        Ok(report) => {
            if json_out {
                println!(
                    "{{\"totalFiles\":{},\"durationMs\":{},\"errors\":{},\"warnings\":{},\"findings\":{}}}",
                    report.total_files,
                    report.duration_ms,
                    report.error_count(),
                    report.warning_count(),
                    report.findings.len()
                );
            } else {
                println!(
                    "=== Synapse Security 보안 감사 결과 ({}개 파일 · {}ms) ===",
                    report.total_files, report.duration_ms
                );
                println!(
                    "오류(Error): {}건 | 경고(Warning): {}건 | 총 항목: {}건",
                    report.error_count(),
                    report.warning_count(),
                    report.findings.len()
                );
                for f in &report.findings {
                    println!(
                        "  [{}][{}] {}:{} - {}",
                        f.severity.as_str().to_uppercase(),
                        f.rule_id,
                        f.file.display(),
                        f.line,
                        f.message
                    );
                }
            }
            if report.has_errors() { 1 } else { 0 }
        }
        Err(e) => {
            eprintln!("[synapse-security 오류] {e}");
            2
        }
    }
}

fn cmd_keygen(args: &[String]) -> i32 {
    let mut out_dir = PathBuf::from(STATE_DIR_NAME);
    let mut i = 0;
    while i < args.len() {
        if (args[i] == "--out" || args[i] == "-o") && i + 1 < args.len() {
            out_dir = PathBuf::from(&args[i + 1]);
            i += 2;
            continue;
        }
        if !args[i].starts_with('-') {
            out_dir = PathBuf::from(&args[i]);
        }
        i += 1;
    }
    if let Err(e) = fs::create_dir_all(&out_dir) {
        eprintln!("키 저장 디렉토리 생성 실패: {e}");
        return 1;
    }
    match generate_ed25519_keypair() {
        Ok(kp) => {
            let priv_path = out_dir.join(ED25519_KEY_FILE_NAME);
            let pub_path = out_dir.join(ED25519_PUB_FILE_NAME);
            if let Err(e) = fs::write(&priv_path, format!("{}\n", hex_encode(&kp.seed))) {
                eprintln!("개인키 저장 실패: {e}");
                return 1;
            }
            if let Err(e) = fs::write(&pub_path, format!("{}\n", hex_encode(&kp.public_key))) {
                eprintln!("공개키 저장 실패: {e}");
                return 1;
            }
            println!("=== Ed25519 서명 키쌍 생성 완료 (RFC 8032 · 외부 의존성 0개) ===");
            println!("개인키 (보안 유지) : {}", priv_path.display());
            println!("공개키 (검증 배포) : {}", pub_path.display());
            println!("공개키 HEX         : {}", hex_encode(&kp.public_key));
            0
        }
        Err(e) => {
            eprintln!("Ed25519 키쌍 생성 실패: {e}");
            1
        }
    }
}

fn cmd_sign(args: &[String]) -> i32 {
    let mut target = PathBuf::from(".");
    let mut key_path: Option<PathBuf> = None;
    let mut hmac_secret: Option<String> = env::var(ENV_HMAC_SECRET).ok();
    let mut out_path: Option<PathBuf> = None;
    let mut allow_errors = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" | "-k" if i + 1 < args.len() => {
                key_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--hmac-secret" if i + 1 < args.len() => {
                hmac_secret = Some(args[i + 1].clone());
                i += 1;
            }
            "--out" | "-o" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--allow-errors" => allow_errors = true,
            other if !other.starts_with('-') => target = PathBuf::from(other),
            _ => {}
        }
        i += 1;
    }

    let root = if target.is_file() {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        target.clone()
    };
    let dest = out_path.unwrap_or_else(|| default_attestation_path(&root));
    let mut extra_ignores = Vec::new();
    if let Ok(rel) = dest.strip_prefix(&root) {
        extra_ignores.push(rel.to_string_lossy().replace('\\', "/"));
    }

    let engine = SecurityEngine {
        extra_ignores: extra_ignores.clone(),
        ..SecurityEngine::default()
    };
    let report = match engine.scan_path(&target) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[보안 감사 실패] {e}");
            return 2;
        }
    };
    if report.has_errors() && !allow_errors {
        eprintln!(
            "[서명 거부] 보안 오류 {}건이 발견되어 증명서를 발급할 수 없습니다. (강제 발급: --allow-errors)",
            report.error_count()
        );
        return 1;
    }

    let att = if let Some(secret) = hmac_secret {
        match sign_workspace_hmac(
            &target,
            report.error_count(),
            report.warning_count(),
            &extra_ignores,
            engine.threads,
            secret.as_bytes(),
        ) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("[HMAC 서명 실패] {e}");
                return 1;
            }
        }
    } else {
        let seed_hex = if let Ok(env_key) = env::var(ENV_SIGN_KEY) {
            env_key
        } else {
            let kp_file = key_path.unwrap_or_else(|| root.join(STATE_DIR_NAME).join(ED25519_KEY_FILE_NAME));
            match fs::read_to_string(&kp_file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!(
                        "Ed25519 개인키를 읽을 수 없습니다 ({}): {e}\n`synapse-security keygen` 실행 또는 --key / SYNAPSE_SIGN_KEY / --hmac-secret을 지정하세요.",
                        kp_file.display()
                    );
                    return 1;
                }
            }
        };
        let seed_vec = match hex_decode(&seed_hex) {
            Ok(v) if v.len() == 32 => v,
            _ => {
                eprintln!("유효하지 않은 Ed25519 개인키 형식입니다 (32바이트 HEX 필요).");
                return 1;
            }
        };
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_vec);
        let res = sign_workspace_ed25519(
            &target,
            report.error_count(),
            report.warning_count(),
            &extra_ignores,
            engine.threads,
            &seed,
        );
        zeroize_bytes(&mut seed);
        match res {
            Ok(a) => a,
            Err(e) => {
                eprintln!("[Ed25519 서명 실패] {e}");
                return 1;
            }
        }
    };

    if let Some(parent) = dest.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(&dest, att.to_json()) {
        eprintln!("증명서 저장 실패: {e}");
        return 1;
    }
    println!("=== Synapse Security 암호화 증명서 서명 완료 ===");
    println!("알고리즘     : {}", att.algorithm.as_str());
    println!("대상 파일 수 : {}개 (보안 오류 {} / 경고 {})", att.total_files, att.finding_errors, att.finding_warnings);
    println!("머클 루트    : {}", att.merkle_root);
    println!("저장 경로    : {}", dest.display());
    0
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut target = PathBuf::from(".");
    let mut pub_path: Option<PathBuf> = None;
    let mut hmac_secret: Option<String> = env::var(ENV_HMAC_SECRET).ok();
    let mut att_path: Option<PathBuf> = None;
    let mut allow_embedded_pubkey = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pub" | "-p" if i + 1 < args.len() => {
                pub_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--hmac-secret" if i + 1 < args.len() => {
                hmac_secret = Some(args[i + 1].clone());
                i += 1;
            }
            "--attestation" | "-a" if i + 1 < args.len() => {
                att_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--allow-embedded-pubkey" => allow_embedded_pubkey = true,
            other if !other.starts_with('-') => target = PathBuf::from(other),
            _ => {}
        }
        i += 1;
    }

    let root = if target.is_file() {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        target.clone()
    };
    let src = att_path.unwrap_or_else(|| default_attestation_path(&root));
    let mut extra_ignores = Vec::new();
    if let Ok(rel) = src.strip_prefix(&root) {
        extra_ignores.push(rel.to_string_lossy().replace('\\', "/"));
    }

    let att_text = match fs::read_to_string(&src) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("증명서 파일을 읽을 수 없습니다 ({}): {e}", src.display());
            return 2;
        }
    };
    let att = match SecurityAttestation::from_json(&att_text) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("증명서 파싱 실패: {e}");
            return 2;
        }
    };

    let pinned_pub: Option<[u8; 32]> = if let Some(ref pp) = pub_path {
        let hex = match fs::read_to_string(pp) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("공개키 파일 읽기 실패 ({}): {e}", pp.display());
                return 2;
            }
        };
        let bytes = match hex_decode(&hex) {
            Ok(v) if v.len() == 32 => v,
            _ => {
                eprintln!("유효하지 않은 Ed25519 공개키 형식입니다 (32바이트 HEX 필요).");
                return 2;
            }
        };
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Some(arr)
    } else {
        None
    };

    let threads = SecurityEngine::default().threads;
    match verify_workspace_attestation(
        &target,
        &extra_ignores,
        threads,
        &att,
        pinned_pub.as_ref(),
        allow_embedded_pubkey,
        hmac_secret.as_deref().map(|s| s.as_bytes()),
    ) {
        Ok(res) => {
            println!("=== Synapse Security 무결성 검증 결과 ===");
            println!("서명 진위    : {}", if res.signature_valid { "PASS (유효)" } else { "FAIL (위변조)" });
            println!("머클 루트    : {}", if res.merkle_matched { "PASS (일치)" } else { "FAIL (파일 변경 감지)" });
            println!("판정         : {}", res.message);
            if res.valid { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("[검증 차단] {e}");
            2
        }
    }
}

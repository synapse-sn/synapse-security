//! Synapse Security CLI (`synapse-security.exe`)

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::adaptive::{
    analyze_security_trend, calibrate_immune_policy, compute_security_hotspots,
    SecurityTimeSeriesStore,
};
use crate::config::{
    ED25519_KEY_FILE_NAME, ED25519_PUB_FILE_NAME, ENV_HMAC_SECRET, ENV_SIGN_KEY, STATE_DIR_NAME,
};
use crate::crypto::{
    default_attestation_path, generate_ed25519_keypair, hex_decode, hex_encode,
    sign_workspace_ed25519, sign_workspace_hmac, verify_workspace_attestation, zeroize_bytes,
    SecurityAttestation,
};
use crate::quarantine::{list_quarantined, quarantine_file, restore_quarantined};
use crate::watch::run_watch_pulse;
use crate::SecurityEngine;

const HELP_TEXT: &str = "\
Synapse Security Shield v0.2.0 (외부 의존성 0개 · 시계열 이상탐지 · 자기개선 면역 · Ed25519 서명 보안 프로그램)

사용법:
  synapse-security scan [경로] [--strict] [-j]         시크릿·SQLi·약한암호화·고엔트로피·PE Authenticode 감사
  synapse-security watch [경로] [--interval <초>] [--once]
                                                       실시간 보안 감시 (시계열 기록 · 랜섬웨어 이상탐지 · 면역 태세 자동 조정)
  synapse-security trend [경로]                        시계열 보안 추세 & Z-Score 이상 급증 분석
  synapse-security hotspots [경로]                     시계열 EMA 기반 보안 위험 핫스팟 TOP-10
  synapse-security immune [경로] [--apply]             자기 개선 면역 정책 분석 및 안전 WARN 보정 적용
  synapse-security quarantine <add|list|restore> ...   위협 파일 XOR 무력화 안전 격리 및 무결성 복구
  synapse-security keygen [--out <디렉토리>]            Ed25519 서명 키쌍 생성 (ed25519.key / .pub)
  synapse-security sign [경로] [--key <파일> | --hmac-secret <키>] [--out <파일>] [--allow-errors]
  synapse-security verify [경로] --pub <파일> [--attestation <파일>]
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
        "watch" => cmd_watch(&args[1..]),
        "trend" => cmd_trend(&args[1..]),
        "hotspots" => cmd_hotspots(&args[1..]),
        "immune" => cmd_immune(&args[1..]),
        "quarantine" => cmd_quarantine(&args[1..]),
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

fn cmd_watch(args: &[String]) -> i32 {
    let mut target = PathBuf::from(".");
    let mut interval_override: Option<u64> = None;
    let mut once = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--interval" | "-i" if i + 1 < args.len() => {
                interval_override = args[i + 1].parse::<u64>().ok();
                i += 1;
            }
            "--once" => once = true,
            other if !other.starts_with('-') => target = PathBuf::from(other),
            _ => {}
        }
        i += 1;
    }

    let engine = SecurityEngine::default();
    let mut prev_hashes: HashMap<String, String> = HashMap::new();
    println!("=== Synapse Security Shield 실시간 감시 시작: {} ===", target.display());
    loop {
        match run_watch_pulse(&target, &engine, &mut prev_hashes) {
            Ok(pulse) => {
                let next_sec = interval_override.unwrap_or_else(|| pulse.posture.recommended_watch_interval_sec());
                println!(
                    "[PULSE][{}] 파일={} | 변경={} | 고엔트로피={} | 오류={} 경고={} | {}ms | 다음={}s | {}",
                    pulse.posture.as_str(),
                    pulse.total_files,
                    pulse.changed_files,
                    pulse.high_entropy_files,
                    pulse.error_count,
                    pulse.warning_count,
                    pulse.duration_ms,
                    next_sec,
                    pulse.trend.summary_note
                );
                if once {
                    return if pulse.error_count > 0 || pulse.trend.ransomware_spike_detected { 1 } else { 0 };
                }
                thread::sleep(Duration::from_secs(next_sec.max(1)));
            }
            Err(e) => {
                eprintln!("[실시간 감시 오류] {e}");
                return 2;
            }
        }
    }
}

fn cmd_trend(args: &[String]) -> i32 {
    let root = args.first().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let store = SecurityTimeSeriesStore::load(&root);
    let t = analyze_security_trend(&store.records);
    println!("=== Synapse Security 시계열 보안 추세 리포트 ===");
    println!("누적 감시 횟수   : {}회", t.total_runs);
    println!("최근 진단        : 오류 {}건 | 경고 {}건 | 변경 {}건 | 고엔트로피 {}건", t.latest_errors, t.latest_warnings, t.latest_changed_files, t.latest_high_entropy_files);
    println!("Z-Score          : 위협 {:.2}σ | 파일변경/엔트로피 {:.2}σ", t.threat_zscore_x100 as f64 / 100.0, t.change_zscore_x100 as f64 / 100.0);
    println!("상태 진단        : {}", t.summary_note);
    0
}

fn cmd_hotspots(args: &[String]) -> i32 {
    let root = args.first().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let store = SecurityTimeSeriesStore::load(&root);
    let list = compute_security_hotspots(&store.records, 10);
    println!("=== 시계열 EMA 보안 위험 핫스팟 TOP-10 ===");
    if list.is_empty() {
        println!("누적된 보안 위험 핫스팟이 없습니다.");
        return 0;
    }
    for (idx, h) in list.iter().enumerate() {
        println!("{:>2}. {} (EMA 위험도 {:.3} | 누적 {}회)", idx + 1, h.rel_path, h.ema_risk_x1000 as f64 / 1000.0, h.hit_runs);
    }
    0
}

fn cmd_immune(args: &[String]) -> i32 {
    let apply = args.iter().any(|a| a == "--apply");
    let root = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let store = SecurityTimeSeriesStore::load(&root);
    match calibrate_immune_policy(&root, &store.records, apply) {
        Ok(rep) => {
            println!("=== Synapse Security 자기 개선 면역 엔진 ===");
            println!("현재 면역 태세   : {} (권장 감시 주기 {}초)", rep.posture.as_str(), rep.recommended_interval_sec);
            if rep.suggested_mute_rules.is_empty() {
                println!("자동 완화 대상 WARN 규칙 없음 (치명 규칙은 영구 하드락 보호)");
            } else {
                for (r, c) in &rep.suggested_mute_rules {
                    println!("  - 완화 제안: {r} (반복 승인 {c}회)");
                }
            }
            if !rep.blocked_critical_rules.is_empty() {
                println!("영구 하드락 보호됨: {}", rep.blocked_critical_rules.join(", "));
            }
            if let Some(p) = rep.saved_path {
                println!("면역 정책 저장 완료: {p}");
            }
            0
        }
        Err(e) => {
            eprintln!("[면역 보정 오류] {e}");
            1
        }
    }
}

fn cmd_quarantine(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        eprintln!("사용법: synapse-security quarantine <add <파일> [사유] | list [루트] | restore <ID> [루트]>");
        return 2;
    };
    match sub {
        "list" => {
            let root = args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
            let list = list_quarantined(&root);
            println!("=== 안전 격리소 목록 ({}건) ===", list.len());
            for e in list {
                println!("  {} | {} ({} bytes) | 사유: {}", e.id, e.original_path, e.size_bytes, e.reason);
            }
            0
        }
        "add" => {
            let Some(file) = args.get(1) else {
                eprintln!("격리할 파일 경로를 지정하세요.");
                return 2;
            };
            let reason = args.get(2).map(|s| s.as_str()).unwrap_or("수동 보안 격리");
            let root = PathBuf::from(".");
            match quarantine_file(&root, Path::new(file), reason) {
                Ok(e) => {
                    println!("격리 완료: {} -> ID {}", e.original_path, e.id);
                    0
                }
                Err(err) => {
                    eprintln!("[격리 실패] {err}");
                    1
                }
            }
        }
        "restore" => {
            let Some(id) = args.get(1) else {
                eprintln!("복구할 격리 ID를 지정하세요.");
                return 2;
            };
            let root = args.get(2).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
            match restore_quarantined(&root, id) {
                Ok(e) => {
                    println!("무결성 검증 후 복구 완료: {} -> {}", e.id, e.original_path);
                    0
                }
                Err(err) => {
                    eprintln!("[복구 실패] {err}");
                    1
                }
            }
        }
        _ => {
            eprintln!("알 수 없는 quarantine 하위 명령: {sub}");
            2
        }
    }
}

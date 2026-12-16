use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use synapse_security::{
    ed25519_keypair_from_seed, generate_ed25519_keypair, hex_decode, hex_encode, hmac_sha256_hex,
    sign_ed25519, sign_workspace_ed25519, sign_workspace_hmac, verify_ed25519, verify_hmac_sha256,
    verify_workspace_attestation, SecurityAttestation, SecurityEngine,
};

fn make_temp_dir(tag: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("synapse_sec_{tag}_{ns}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_rfc8032_ed25519_and_rfc4231_hmac() {
    // RFC 8032 §7.1 벡터 1
    let seed1: [u8; 32] = hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .unwrap()
        .try_into()
        .unwrap();
    let kp1 = ed25519_keypair_from_seed(seed1);
    assert_eq!(
        hex_encode(&kp1.public_key),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let sig1 = sign_ed25519(&seed1, b"");
    assert_eq!(
        hex_encode(&sig1),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    assert!(verify_ed25519(&kp1.public_key, b"", &sig1));
    assert!(!verify_ed25519(&kp1.public_key, b"bad", &sig1));

    // RFC 4231 HMAC-SHA256 벡터 1
    let key = [0x0bu8; 20];
    let mac = hmac_sha256_hex(&key, b"Hi There");
    assert_eq!(
        mac,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert!(verify_hmac_sha256(&key, b"Hi There", &mac));
}

#[test]
fn test_attestation_pinned_pubkey_and_tamper_detection() {
    let dir = make_temp_dir("attest");
    fs::write(dir.join("app.rs"), "pub fn safe() -> i32 { 1 }\n").unwrap();

    let kp = generate_ed25519_keypair().unwrap();
    let att = sign_workspace_ed25519(&dir, 0, 0, &[], 4, &kp.seed).unwrap();
    let parsed = SecurityAttestation::from_json(&att.to_json()).unwrap();

    // P0 보안 정책: --pub 없이 검증 시도 시 기본 차단되어야 함!
    let err = verify_workspace_attestation(&dir, &[], 4, &parsed, None, false, None).unwrap_err();
    assert!(err.contains("SIG-PIN-001"), "공개키 핀닝 미강제: {err}");

    // 신뢰된 공개키 핀닝 검증 통과
    let ok = verify_workspace_attestation(&dir, &[], 4, &parsed, Some(&kp.public_key), false, None)
        .unwrap();
    assert!(ok.valid && ok.signature_valid && ok.merkle_matched);

    // HMAC 검증 통과
    let att_h = sign_workspace_hmac(&dir, 0, 0, &[], 4, b"ci-secret").unwrap();
    let ok_h = verify_workspace_attestation(&dir, &[], 4, &att_h, None, false, Some(b"ci-secret"))
        .unwrap();
    assert!(ok_h.valid);

    // 1바이트 파일 변조 시 즉시 머클 루트 불일치 차단
    fs::write(dir.join("app.rs"), "pub fn safe() -> i32 { 2 }\n").unwrap();
    let tampered =
        verify_workspace_attestation(&dir, &[], 4, &parsed, Some(&kp.public_key), false, None)
            .unwrap();
    assert!(!tampered.valid && !tampered.merkle_matched);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_security_scanner_secrets_sqli_crypto_and_authenticode() {
    let dir = make_temp_dir("scan");
    fs::write(
        dir.join("vuln.ts"),
        "const q = `SELECT * FROM users WHERE id = ${uid}`;\n\
         const h = crypto.createHash('md5');\n\
         const c = createCipheriv('AES-256-ECB', k, null);\n\
         eval(input);\n",
    )
    .unwrap();

    let mut bad_pe = vec![0u8; 512];
    bad_pe[0..2].copy_from_slice(b"MZ");
    bad_pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bad_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    bad_pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    bad_pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
    bad_pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
    bad_pe[0x98 + 144..0x98 + 148].copy_from_slice(&400u32.to_le_bytes());
    bad_pe[0x98 + 148..0x98 + 152].copy_from_slice(&9999u32.to_le_bytes());
    fs::write(dir.join("broken.dll"), &bad_pe).unwrap();

    let report = SecurityEngine::default().scan_path(&dir).unwrap();
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"SEC002"), "SQLi 누락: {ids:?}");
    assert!(ids.contains(&"SEC003"), "eval 누락: {ids:?}");
    assert!(ids.contains(&"SEC-CRYPTO-001"), "MD5 누락: {ids:?}");
    assert!(ids.contains(&"SEC-CRYPTO-003"), "ECB 누락: {ids:?}");
    assert!(ids.contains(&"BIN-SIGN-002"), "Authenticode 손상 누락: {ids:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_timeseries_anomaly_immune_hardlock_entropy_and_quarantine() {
    use std::collections::HashMap;
    use synapse_security::{
        analyze_security_trend, calibrate_immune_policy, compute_security_hotspots,
        evaluate_immune_posture, list_quarantined, quarantine_file, restore_quarantined,
        run_watch_pulse, shannon_entropy_x100, ImmunePosture, SecurityTelemetryRecord,
    };

    let dir = make_temp_dir("shield_ts");

    // 1) Shannon Entropy: 평문(~4.0) vs 고엔트로피 난수/암호화(>=7.5) 판정
    let plain = b"pub fn hello_world() { let x = 1 + 2; }\n".repeat(40);
    let mut pseudo_enc = Vec::with_capacity(2048);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..2048 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        pseudo_enc.push((state >> 24) as u8);
    }
    assert!(shannon_entropy_x100(&plain) < 550);
    assert!(shannon_entropy_x100(&pseudo_enc) >= 750);

    // 2) 시계열 Z-Score 랜섬웨어/위협 급증 탐지 + EMA 핫스팟 + 자기개선 면역 하드락 검증
    let history = vec![
        SecurityTelemetryRecord {
            timestamp_sec: 1,
            total_files: 100,
            changed_files: 0,
            high_entropy_files: 0,
            error_count: 0,
            warning_count: 1,
            duration_ms: 5,
            merkle_root: "a".into(),
            threat_files: vec!["src/risky.ts".into()],
            allowed_rules: vec!["SEC-CRYPTO-001".into(), "SEC001".into()],
        },
        SecurityTelemetryRecord {
            timestamp_sec: 2,
            total_files: 100,
            changed_files: 1,
            high_entropy_files: 0,
            error_count: 0,
            warning_count: 1,
            duration_ms: 5,
            merkle_root: "b".into(),
            threat_files: vec!["src/risky.ts".into()],
            allowed_rules: vec!["SEC-CRYPTO-001".into(), "SEC001".into()],
        },
        SecurityTelemetryRecord {
            timestamp_sec: 3,
            total_files: 100,
            changed_files: 0,
            high_entropy_files: 0,
            error_count: 0,
            warning_count: 1,
            duration_ms: 5,
            merkle_root: "c".into(),
            threat_files: vec!["src/risky.ts".into()],
            allowed_rules: vec!["SEC-CRYPTO-001".into(), "SEC001".into()],
        },
        SecurityTelemetryRecord {
            timestamp_sec: 4,
            total_files: 100,
            changed_files: 25,
            high_entropy_files: 12, // 랜섬웨어 의심 급증!
            error_count: 3,
            warning_count: 5,
            duration_ms: 15,
            merkle_root: "d".into(),
            threat_files: vec!["src/risky.ts".into()],
            allowed_rules: vec![],
        },
    ];
    let trend = analyze_security_trend(&history);
    assert!(trend.ransomware_spike_detected, "랜섬웨어 급증 탐지 실패");
    assert_eq!(evaluate_immune_posture(&history), ImmunePosture::Lockdown);

    let hotspots = compute_security_hotspots(&history, 5);
    assert_eq!(hotspots[0].rel_path, "src/risky.ts");

    let cal = calibrate_immune_policy(&dir, &history, true).unwrap();
    assert!(cal.suggested_mute_rules.iter().any(|(r, _)| r == "SEC-CRYPTO-001"));
    assert!(cal.blocked_critical_rules.contains(&"SEC001".to_string()), "SEC001 하드락 보호 실패!");
    assert!(cal.saved_path.is_some());

    // 3) 안전 격리소(Quarantine) XOR 봉인 -> 원본 제거 -> 무결성 복구 검증
    let target_f = dir.join("malicious.ts");
    fs::write(&target_f, "eval(user_input);\n").unwrap();
    let q_entry = quarantine_file(&dir, &target_f, "SEC003 위험 실행").unwrap();
    assert!(!target_f.exists(), "격리 후 원본 파일이 남아 있음");
    assert_eq!(list_quarantined(&dir).len(), 1);
    let restored = restore_quarantined(&dir, &q_entry.id).unwrap();
    assert_eq!(restored.id, q_entry.id);
    assert_eq!(fs::read_to_string(&target_f).unwrap(), "eval(user_input);\n");
    assert!(list_quarantined(&dir).is_empty());

    // 4) 실시간 감시 펄스(Watch Pulse) 실행 및 시계열 저장 검증
    let mut prev = HashMap::new();
    let engine = SecurityEngine::default();
    let p1 = run_watch_pulse(&dir, &engine, &mut prev).unwrap();
    assert_eq!(p1.changed_files, 0);
    fs::write(&target_f, "const safe = 1;\n").unwrap();
    let p2 = run_watch_pulse(&dir, &engine, &mut prev).unwrap();
    assert_eq!(p2.changed_files, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_drive_incremental_watch_auto_quarantine_and_system_safeguard() {
    use std::path::Path;
    use synapse_security::{
        is_quarantine_protected_path, list_available_drives, list_quarantined,
        restore_quarantined, run_drive_watch_pulse, DriveWatchCache, WatchOptions,
    };

    // 1) OS 시스템 보호 경로는 절대 자동 격리 금지
    assert!(is_quarantine_protected_path(Path::new(r"C:\Windows\System32\kernel32.dll")));
    assert!(is_quarantine_protected_path(Path::new(r"C:\Program Files\App\core.exe")));
    assert!(!is_quarantine_protected_path(Path::new(r"D:\workspace\evil.ts")));

    // 2) 드라이브 자동 열거 확인 (최소 1개 이상)
    let drives = list_available_drives();
    assert!(!drives.is_empty(), "감시 가능한 드라이브가 1개도 감지되지 않음");

    // 3) 증분 0-Read 감시 + 치명 위협 자동 격리 + 복구 시나리오
    let dir = make_temp_dir("drive_auto_q");
    let safe_file = dir.join("clean.ts");
    let evil_file = dir.join("ransom_drop.ts");
    fs::write(&safe_file, "export const ok = true;\n").unwrap();

    // 고엔트로피 랜섬웨어 더미 파일 생성
    let mut enc = Vec::with_capacity(2048);
    let mut st: u32 = 0xCAFE_BABE;
    for _ in 0..2048 {
        st = st.wrapping_mul(1664525).wrapping_add(1013904223);
        enc.push((st >> 24) as u8);
    }
    fs::write(&evil_file, &enc).unwrap();

    let mut cache = DriveWatchCache::default();
    let engine = SecurityEngine::default();
    let opts = WatchOptions {
        auto_quarantine: true,
        max_auto_quarantine: 16,
        incremental_zero_read: true,
    };

    // 첫 펄스: evil_file 탐지 및 즉시 자동 격리
    let r1 = run_drive_watch_pulse(&[dir.clone()], &dir, &engine, &mut cache, &opts).unwrap();
    assert_eq!(r1.auto_quarantined.len(), 1, "고엔트로피 파일 자동 격리 실패");
    assert!(!evil_file.exists(), "자동 격리 후 원본 위협 파일이 남아 있음");
    assert!(safe_file.exists(), "정상 파일이 잘못 격리됨");
    assert_eq!(list_quarantined(&dir).len(), 1);

    // 두 번째 펄스: 0-Read 증분 캐시로 변경 없음(scanned_files == 0)
    let r2 = run_drive_watch_pulse(&[dir.clone()], &dir, &engine, &mut cache, &opts).unwrap();
    assert_eq!(r2.scanned_files, 0, "0-Read 증분 스킵 미작동: {}", r2.scanned_files);
    assert!(r2.auto_quarantined.is_empty());

    // 격리된 파일 원클릭 무손실 복구
    let qid = r1.auto_quarantined[0].id.clone();
    let restored = restore_quarantined(&dir, &qid).unwrap();
    assert_eq!(restored.id, qid);
    assert!(evil_file.exists(), "복구 후 원본 파일이 생성되지 않음");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn test_win32_kernel_realtime_watch_and_instant_auto_quarantine() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use synapse_security::{start_kernel_watch, KernelWatchConfig};

    let dir = make_temp_dir("kernel_rt");
    let (tx, rx) = mpsc::channel();

    let cfg = KernelWatchConfig {
        auto_quarantine: true,
        max_auto_quarantine: 16,
        debounce_ms: 40,
    };
    let handle = start_kernel_watch(vec![dir.clone()], dir.clone(), cfg, move |ev| {
        let _ = tx.send(ev);
    })
    .unwrap();

    // 커널 리스너 준비 대기 (짧은 양보)
    std::thread::sleep(Duration::from_millis(40));

    // 실시간 공격 시뮬레이션: 고엔트로피 랜섬웨어 파일 드롭
    let drop_path = dir.join("instant_ransom.ts");
    let mut payload = Vec::with_capacity(2048);
    let mut s: u32 = 0xDEAD_BEEF;
    for _ in 0..2048 {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        payload.push((s >> 24) as u8);
    }

    let t0 = Instant::now();
    fs::write(&drop_path, &payload).unwrap();

    // 폴링 없이 커널 이벤트만으로 1.5초 이내 탐지 & 자동 격리 수신 확인
    let ev = rx
        .recv_timeout(Duration::from_millis(1500))
        .expect("Win32 커널 실시간 이벤트가 수신되지 않았습니다");
    let react_ms = t0.elapsed().as_millis();

    assert_eq!(ev.auto_quarantined.len(), 1, "커널 자동 격리 실패: {ev:?}");
    assert!(!drop_path.exists(), "커널 자동 격리 후 원본 파일이 남아 있음");
    assert!(
        react_ms < 500,
        "커널 이벤트 반응 속도가 기대치(500ms)를 초과했습니다: {react_ms}ms"
    );

    // 깔끔한 즉시 종료 검증 (스레드 행 없음)
    let stop_t0 = Instant::now();
    handle.stop();
    assert!(
        stop_t0.elapsed().as_millis() < 500,
        "커널 감시 종료 지연: {}ms",
        stop_t0.elapsed().as_millis()
    );

    let _ = fs::remove_dir_all(&dir);
}

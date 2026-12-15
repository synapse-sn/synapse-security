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

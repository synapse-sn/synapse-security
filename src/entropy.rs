//! 순수 Rust Shannon Entropy 계산기 (랜섬웨어 암호화 파일 · 난독화 페이로드 탐지)

use crate::config::{ENTROPY_MIN_SAMPLE_BYTES, RANSOMWARE_ENTROPY_THRESHOLD_X100};

/// 바이트 슬라이스의 Shannon Entropy를 `0..=800` (bits/byte × 100) 정수로 반환
pub fn shannon_entropy_x100(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            h -= p * p.log2();
        }
    }
    (h * 100.0).round().clamp(0.0, 800.0) as u32
}

/// 일반 텍스트/소스 파일이 랜섬웨어 암호화·고압축 난독화 의심 수준인지 판정
pub fn is_suspicious_high_entropy(bytes: &[u8]) -> (bool, u32) {
    if bytes.len() < ENTROPY_MIN_SAMPLE_BYTES {
        return (false, 0);
    }
    let sample = if bytes.len() > 65536 {
        &bytes[..65536]
    } else {
        bytes
    };
    let ent = shannon_entropy_x100(sample);
    (ent >= RANSOMWARE_ENTROPY_THRESHOLD_X100, ent)
}

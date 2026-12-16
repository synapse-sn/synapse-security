//! 안전 격리소 (Quarantine): 위협 파일 XOR 무력화 봉인(`.sqrn`) · 메타데이터 보존 · 원클릭 복구

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{
    AUTO_QUARANTINE_RULES, QUARANTINE_DIR_NAME, QUARANTINE_INDEX_NAME, QUARANTINE_XOR_MASK,
    STATE_DIR_NAME, SYSTEM_PROTECTED_PATH_MARKERS,
};
use crate::crypto::{generate_ed25519_keypair, sha256_hex, sha256_raw};

const SQRN_V2_MAGIC: &[u8; 8] = b"SQRN2CTR";
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
static QUARANTINE_IO_LOCK: Mutex<()> = Mutex::new(());

/// SHA-256 CTR 스트림 키블록 생성 (외부 크레이트 0개 · 파일별 256-bit 랜덤 키)
fn derive_ctr_block(key: &[u8; 32], counter: u64) -> [u8; 32] {
    let mut input = [0u8; 40];
    input[..32].copy_from_slice(key);
    input[32..40].copy_from_slice(&counter.to_le_bytes());
    sha256_raw(&input)
}

fn xor_stream_chunk(buf: &mut [u8], key: &[u8; 32], byte_offset: u64) {
    let mut i = 0usize;
    while i < buf.len() {
        let abs = byte_offset + i as u64;
        let block_idx = abs / 32;
        let in_block = (abs % 32) as usize;
        let ks = derive_ctr_block(key, block_idx);
        let take = (32 - in_block).min(buf.len() - i);
        for j in 0..take {
            buf[i + j] ^= ks[in_block + j];
        }
        i += take;
    }
}

/// OS 핵심 파일·격리소 자체·실행 중인 보안 프로그램은 어떤 경우에도 격리 금지
pub fn is_quarantine_protected_path(target_file: &Path) -> bool {
    let lower = target_file.to_string_lossy().to_ascii_lowercase();
    if SYSTEM_PROTECTED_PATH_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return true;
    }
    if let Ok(exe) = std::env::current_exe() {
        if exe.to_string_lossy().eq_ignore_ascii_case(&lower) {
            return true;
        }
    }
    false
}

/// 자동 격리 대상 치명 보안 규칙 여부 판정
pub fn should_auto_quarantine(rule_id: &str) -> bool {
    AUTO_QUARANTINE_RULES.iter().any(|r| *r == rule_id)
}

/// 드라이브 루트(예: `C:\`)는 쓰기 권한 제한이 있으므로 사용자 로컬 안전 금고로 매핑
pub fn resolve_state_root(target: &Path) -> PathBuf {
    let is_drive_root = target.parent().is_none()
        || target
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .ends_with(':');
    if !is_drive_root {
        return target.to_path_buf();
    }
    let drive_tag: String = target
        .to_string_lossy()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    let tag = if drive_tag.is_empty() {
        "SYSTEM".to_string()
    } else {
        format!("DRIVE_{drive_tag}")
    };
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app)
            .join("SynapseSecurity")
            .join("vaults")
            .join(tag);
    }
    std::env::temp_dir().join("SynapseSecurity").join(tag)
}

#[derive(Debug, Clone)]
pub struct QuarantinedEntry {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub reason: String,
    pub timestamp_sec: u64,
    pub size_bytes: usize,
}

fn quarantine_dir(root: &Path) -> PathBuf {
    root.join(STATE_DIR_NAME).join(QUARANTINE_DIR_NAME)
}

/// 지정 파일을 원자적 선이동(TOCTOU 제거) 후 256-bit 랜덤 키 64KB 완전 스트리밍 CTR 암호화로 봉인
pub fn quarantine_file(
    root: &Path,
    target_file: &Path,
    reason: &str,
) -> Result<QuarantinedEntry, String> {
    let _guard = QUARANTINE_IO_LOCK
        .lock()
        .map_err(|_| "격리소 동기화 잠금 획득 실패".to_string())?;
    if !target_file.is_file() {
        return Err(format!("격리 대상 파일이 존재하지 않습니다: {}", target_file.display()));
    }
    if is_quarantine_protected_path(target_file) {
        return Err(format!(
            "시스템 보호 경로 파일은 안전을 위해 격리할 수 없습니다: {}",
            target_file.display()
        ));
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let qdir = quarantine_dir(root);
    fs::create_dir_all(&qdir).map_err(|e| format!("격리소 디렉토리 생성 실패: {e}"))?;

    // 1) TOCTOU 원천 차단: 원본 파일을 격리 스테이징으로 원자적 선이동 (교차 드라이브 시 copy+remove 폴백)
    let pid = std::process::id();
    let staging_path = qdir.join(format!("staging_{ts}_{pid}.raw"));
    let moved_atomically = fs::rename(target_file, &staging_path).is_ok();
    if !moved_atomically {
        fs::copy(target_file, &staging_path).map_err(|e| format!("격리 스테이징 복사 실패: {e}"))?;
    }

    // 2) 파일별 256-bit OS CSPRNG 키 생성 + 64KB 청크 완전 스트리밍(입력+해시+암호화 동시 처리, OOM 0%)
    let key = generate_ed25519_keypair()
        .map(|kp| kp.seed)
        .unwrap_or_else(|_| sha256_raw(format!("FALLBACK:{ts}:{pid}").as_bytes()));

    let tmp_sealed = qdir.join(format!("sealing_{ts}_{pid}.sqrn.tmp"));
    let stream_res = (|| -> Result<(String, usize), String> {
        let in_f = File::open(&staging_path).map_err(|e| format!("격리 스테이징 열기 실패: {e}"))?;
        let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, in_f);
        let out_f = File::create(&tmp_sealed).map_err(|e| format!("격리 임시 파일 생성 실패: {e}"))?;
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out_f);

        writer
            .write_all(SQRN_V2_MAGIC)
            .and_then(|_| writer.write_all(&key))
            .map_err(|e| format!("격리 헤더 쓰기 실패: {e}"))?;

        let mut hasher = synapse_core::Sha256Hasher::new();
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut offset = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("격리 스트리밍 읽기 실패: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            xor_stream_chunk(&mut buf[..n], &key, offset);
            writer
                .write_all(&buf[..n])
                .map_err(|e| format!("격리 스트리밍 봉인 실패: {e}"))?;
            offset += n as u64;
        }
        writer.flush().map_err(|e| format!("격리 파일 플러시 실패: {e}"))?;
        Ok((hasher.finalize_hex(), offset as usize))
    })();

    let (sha, size_bytes) = match stream_res {
        Ok(ok) => ok,
        Err(e) => {
            let _ = fs::remove_file(&tmp_sealed);
            if moved_atomically {
                let _ = fs::rename(&staging_path, target_file);
            } else {
                let _ = fs::remove_file(&staging_path);
            }
            return Err(e);
        }
    };

    let id = format!("q_{}_{}", ts, &sha[..12]);
    let sealed_path = qdir.join(format!("{id}.sqrn"));
    if let Err(e) = fs::rename(&tmp_sealed, &sealed_path) {
        let _ = fs::remove_file(&tmp_sealed);
        if moved_atomically {
            let _ = fs::rename(&staging_path, target_file);
        } else {
            let _ = fs::remove_file(&staging_path);
        }
        return Err(format!("격리 파일 원자적 확정 실패: {e}"));
    }

    let entry = QuarantinedEntry {
        id: id.clone(),
        original_path: target_file.to_string_lossy().to_string(),
        sha256: sha,
        reason: reason.replace('\t', " ").replace('\n', " "),
        timestamp_sec: ts,
        size_bytes,
    };

    let mut entries = list_quarantined(root);
    entries.push(entry.clone());
    if let Err(e) = save_index(root, &entries) {
        let _ = fs::remove_file(&sealed_path);
        if moved_atomically {
            let _ = fs::rename(&staging_path, target_file);
        } else {
            let _ = fs::remove_file(&staging_path);
        }
        return Err(e);
    }

    // 봉인 및 원자적 인덱스 확정 후 스테이징(및 교차 드라이브 원본) 안전 삭제
    let _ = fs::remove_file(&staging_path);
    if !moved_atomically {
        fs::remove_file(target_file).map_err(|e| format!("격리 후 원본 파일 제거 실패: {e}"))?;
    }
    Ok(entry)
}

/// 현재 격리소에 보관 중인 파일 목록 조회
pub fn list_quarantined(root: &Path) -> Vec<QuarantinedEntry> {
    let idx_path = quarantine_dir(root).join(QUARANTINE_INDEX_NAME);
    let Ok(text) = fs::read_to_string(&idx_path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let p: Vec<&str> = line.split('\t').collect();
            if p.len() < 6 || p[0] != "Q1" {
                return None;
            }
            Some(QuarantinedEntry {
                id: p[1].to_string(),
                original_path: p[2].to_string(),
                sha256: p[3].to_string(),
                timestamp_sec: p[4].parse().ok()?,
                size_bytes: p[5].parse().ok()?,
                reason: p.get(6).copied().unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// 격리 ID로 원본 경로에 무손실 복구 (V2 CTR 스트리밍 + V1 레거시 XOR 하위 호환 + SHA-256 무결성 검증)
pub fn restore_quarantined(root: &Path, id: &str) -> Result<QuarantinedEntry, String> {
    let _guard = QUARANTINE_IO_LOCK
        .lock()
        .map_err(|_| "격리소 동기화 잠금 획득 실패".to_string())?;
    let mut entries = list_quarantined(root);
    let Some(pos) = entries.iter().position(|e| e.id == id) else {
        return Err(format!("격리 ID를 찾을 수 없습니다: {id}"));
    };
    let entry = entries[pos].clone();
    let sealed_path = quarantine_dir(root).join(format!("{id}.sqrn"));
    let mut reader = BufReader::with_capacity(
        STREAM_CHUNK_BYTES,
        File::open(&sealed_path).map_err(|e| format!("봉인 파일 열기 실패: {e}"))?,
    );
    let mut sealed = Vec::new();
    reader
        .read_to_end(&mut sealed)
        .map_err(|e| format!("봉인 파일 읽기 실패: {e}"))?;

    let restored: Vec<u8> = if sealed.len() >= 40 && &sealed[..8] == SQRN_V2_MAGIC {
        let mut key = [0u8; 32];
        key.copy_from_slice(&sealed[8..40]);
        let mut out = sealed[40..].to_vec();
        xor_stream_chunk(&mut out, &key, 0);
        out
    } else {
        // 기존 V1 레거시 XOR 봉인 파일 하위 호환 복호화
        sealed.iter().map(|b| b ^ QUARANTINE_XOR_MASK).collect()
    };

    if sha256_hex(&restored) != entry.sha256 {
        return Err("복구 실패: 격리된 봉인 파일의 SHA-256 무결성이 일치하지 않습니다.".to_string());
    }
    let orig = PathBuf::from(&entry.original_path);
    if let Some(parent) = orig.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("복구 디렉토리 생성 실패: {e}"))?;
    }
    fs::write(&orig, &restored).map_err(|e| format!("원본 파일 복구 쓰기 실패: {e}"))?;
    let _ = fs::remove_file(&sealed_path);

    entries.remove(pos);
    save_index(root, &entries)?;
    Ok(entry)
}

fn save_index(root: &Path, entries: &[QuarantinedEntry]) -> Result<(), String> {
    let qdir = quarantine_dir(root);
    fs::create_dir_all(&qdir).map_err(|e| format!("격리소 디렉토리 생성 실패: {e}"))?;
    let mut buf = String::new();
    for e in entries {
        buf.push_str(&format!(
            "Q1\t{}\t{}\t{}\t{}\t{}\t{}\n",
            e.id, e.original_path, e.sha256, e.timestamp_sec, e.size_bytes, e.reason
        ));
    }
    let idx_tmp = qdir.join(format!("{QUARANTINE_INDEX_NAME}.tmp"));
    let idx_final = qdir.join(QUARANTINE_INDEX_NAME);
    fs::write(&idx_tmp, buf).map_err(|e| format!("격리소 임시 인덱스 저장 실패: {e}"))?;
    fs::rename(&idx_tmp, &idx_final).map_err(|e| format!("격리소 인덱스 원자적 교체 실패: {e}"))
}

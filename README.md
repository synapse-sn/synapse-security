# Synapse Security (`synapse-security`)

**외부 크레이트 0개 (100% 순수 Rust `std`)** 통합 보안 감사 · Windows PE Authenticode 검사 · RFC 8032 Ed25519 / RFC 2104 HMAC-SHA256 암호화 서명 엔진 (`[lib]` + `[[bin]]`).

## 주요 특징
- **Zero-Dependency**: `cargo tree` 단일 노드(외부 크레이트 0개), 단일 실행 파일 **~382 KB**
- **암호화 서명 코어 (순수 Rust `std`)**:
  - **RFC 8032 Ed25519** 비대칭 디지털 서명 (Windows `BCryptGenRandom` / Unix `/dev/urandom` OS CSPRNG, Canonical `S < L` 강제, 시드 메모리 즉시 제로화 `zeroize_bytes`)
  - **RFC 2104 HMAC-SHA256** & **FIPS 180-4 SHA-512 / SHA-256** (상수시간 `ct_eq` 비교)
  - **워크스페이스 SHA-256 Merkle Root 증명서**: 서명 이후 1바이트라도 변경 시 `[SIG-TAMPER-001]` 즉시 차단, 검증 시 신뢰된 공개키(`--pub`) 핀닝 기본 강제(`[SIG-PIN-001]`)
- **정적 보안 감사 + 바이너리 무결성**:
  - 시크릿·API 토큰·PEM 개인키(`SEC001`), SQL Injection(`SEC002`), 위험 실행(`SEC003`), XSS(`SEC004`), C 메모리 위험(`SEC005`), 구형 해시 MD5/SHA-1(`SEC-CRYPTO-001`), 취약 ECB 모드(`SEC-CRYPTO-003`)
  - Windows PE(`.dll`/`.exe`) Authenticode 서명 테이블(`DataDirectory[4]`) 존재 및 경계 손상 검사(`BIN-SIGN-001/002`)

## 빠른 시작

```powershell
# 1. 프로젝트 보안 감사 (시크릿 · SQLi · 취약 암호화 · PE Authenticode)
synapse-security scan . --strict

# 2. Ed25519 서명 키쌍 생성 (.synapse-security/ed25519.key, .pub)
synapse-security keygen

# 3. 워크스페이스 머클 루트 기반 암호화 증명서 서명 발급
synapse-security sign . --key .synapse-security/ed25519.key
# 또는 환경변수(SYNAPSE_SIGN_KEY / SYNAPSE_HMAC_SECRET) 자동 사용

# 4. CI/배포 게이트에서 서명 진위 및 파일 위변조 검증 (--pub 핀닝 강제)
synapse-security verify . --pub .synapse-security/ed25519.pub
```

## 빌드 및 테스트

```powershell
cargo build --release
cargo test --release --test security_tests
```

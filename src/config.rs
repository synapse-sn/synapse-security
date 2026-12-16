//! Synapse Security 전역 설정 상수 (하드코딩 금지 원칙 준수)

pub const STATE_DIR_NAME: &str = ".synapse-security";
pub const ATTESTATION_FILE_NAME: &str = "attestation.json";
pub const ED25519_KEY_FILE_NAME: &str = "ed25519.key";
pub const ED25519_PUB_FILE_NAME: &str = "ed25519.pub";
pub const TELEMETRY_FILE_NAME: &str = "security_ts.tsdb";
pub const IMMUNE_RULES_FILE_NAME: &str = "immune_rules.toml";
pub const QUARANTINE_DIR_NAME: &str = "quarantine";
pub const QUARANTINE_INDEX_NAME: &str = "index.tsv";
pub const ENV_SIGN_KEY: &str = "SYNAPSE_SIGN_KEY";
pub const ENV_HMAC_SECRET: &str = "SYNAPSE_HMAC_SECRET";

pub const MAX_SOURCE_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_BINARY_HEADER_BYTES: usize = 4096;

/// 시계열 이상 탐지 · 랜섬웨어 엔트로피 · 자기 개선 면역 상수
pub const TELEMETRY_MAX_RECORDS: usize = 2000;
pub const EMA_ALPHA_NUM: u64 = 3; // alpha = 0.3
pub const EMA_ALPHA_DEN: u64 = 10;
pub const DRIFT_MIN_RUNS: usize = 4;
pub const ANOMALY_ZSCORE_X100: i64 = 220; // 2.20 sigma 이상 시 이상 급증 경보
pub const RANSOMWARE_ENTROPY_THRESHOLD_X100: u32 = 750; // Shannon Entropy >= 7.50 bits/byte
pub const ENTROPY_MIN_SAMPLE_BYTES: usize = 512;
pub const IMMUNE_MIN_ALLOW_COUNT: usize = 3;
pub const QUARANTINE_XOR_MASK: u8 = 0x5A; // 격리 파일 실행 무력화 마스크
pub const DRIVE_MAX_FILES_PER_PULSE: usize = 250_000;
pub const AUTO_QUARANTINE_MAX_PER_PULSE: usize = 64;

/// Win32 ReadDirectoryChangesW 커널 실시간 감시 상수
pub const KERNEL_WATCH_BUFFER_BYTES: usize = 256 * 1024;
pub const KERNEL_WATCH_DEBOUNCE_MS: u64 = 120;
pub const KERNEL_WATCH_READ_RETRY_MS: u64 = 30;
pub const KERNEL_WATCH_BURST_REPORT_MIN_FILES: usize = 8;
pub const KERNEL_WATCH_EVENT_CHANNEL: &str = "shield://kernel-event";

/// 자동 격리 대상 치명 보안 규칙 (랜섬웨어 고엔트로피 · 변조 PE 바이너리 · 치명 코드 위협)
pub const AUTO_QUARANTINE_RULES: &[&str] = &[
    "BIN-SIGN-002",
    "SEC-ENTROPY-001",
    "SEC001",
    "SEC002",
    "SEC003",
];

/// 절대 자동 격리 금지 시스템 보호 경로 패턴 (소문자 기준 부분 일치)
pub const SYSTEM_PROTECTED_PATH_MARKERS: &[&str] = &[
    "\\windows\\",
    "/windows/",
    "\\program files\\",
    "/program files/",
    "\\program files (x86)\\",
    "/program files (x86)/",
    "\\programdata\\",
    "/programdata/",
    "\\$recycle.bin\\",
    "/$recycle.bin/",
    "\\system volume information\\",
    "/system volume information/",
    "\\recovery\\",
    "/recovery/",
    "\\.synapse-security\\",
    "/.synapse-security/",
    "\\synapsesecurity\\",
    "/synapsesecurity/",
];

/// 드라이브 전체 감시 시 스킵할 OS/시스템 최상위 디렉토리 (소문자 비교)
pub const DRIVE_IGNORE_DIRS_LOWER: &[&str] = &[
    "$recycle.bin",
    "system volume information",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "recovery",
    "perflogs",
    "msocache",
    "config.msi",
    "windowsapps",
    "wudownloadcache",
    "appdata",
    ".gemini",
    ".vscode",
    ".vscode-insiders",
    ".cursor",
    ".codex",
    ".cargo",
    ".rustup",
    ".bun",
    ".npm",
    ".pnpm-store",
    "hiberfil.sys",
    "pagefile.sys",
    "swapfile.sys",
];

/// 자기 개선 보정 시 절대 자동 완화 금지(영구 하드락) 치명 보안 규칙
pub const PROTECTED_CRITICAL_RULES: &[&str] = &[
    "SEC001",
    "SEC002",
    "SEC003",
    "BIN-SIGN-002",
    "TS-RANSOM-001",
    "SIG-INVALID-001",
    "SIG-TAMPER-001",
];

pub const DEFAULT_IGNORE_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".synapse-security",
    ".synapse-check",
    ".synapse",
    ".synapse-vault",
    ".wrangler",
    ".cache",
    "cache",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".svelte-kit",
    "__pycache__",
    ".venv",
    "venv",
    "runs",
    "data",
    "datasets",
    "weights",
    "models",
    "checkpoints",
    "artifacts",
    "coverage",
    "logs",
    "tmp",
    "temp",
    "vendor",
    "third_party",
    "OptiScaler",
];

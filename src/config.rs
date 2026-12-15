//! Synapse Security 전역 설정 상수 (하드코딩 금지 원칙 준수)

pub const STATE_DIR_NAME: &str = ".synapse-security";
pub const ATTESTATION_FILE_NAME: &str = "attestation.json";
pub const ED25519_KEY_FILE_NAME: &str = "ed25519.key";
pub const ED25519_PUB_FILE_NAME: &str = "ed25519.pub";
pub const ENV_SIGN_KEY: &str = "SYNAPSE_SIGN_KEY";
pub const ENV_HMAC_SECRET: &str = "SYNAPSE_HMAC_SECRET";

pub const MAX_SOURCE_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_BINARY_HEADER_BYTES: usize = 4096;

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

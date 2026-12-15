//! 순수 Rust `std` 암호화 서명 서브시스템 (외부 크레이트 0개)

pub mod attestation;
pub mod ed25519;
pub mod sha256;
pub mod sha512;

pub use attestation::{
    compute_merkle_root_from_leaves, compute_workspace_merkle_root, default_attestation_path,
    sign_workspace_ed25519, sign_workspace_hmac, verify_workspace_attestation,
    AttestationVerifyResult, SecurityAttestation, SignatureAlgorithm,
};
pub use ed25519::{
    generate_keypair as generate_ed25519_keypair, keypair_from_seed as ed25519_keypair_from_seed,
    sign as sign_ed25519, sign_with_keypair as sign_ed25519_with_keypair, verify as verify_ed25519,
    Ed25519Keypair,
};
pub use sha256::{sha256_hex, sha256_raw};
pub use sha512::{
    ct_eq, hex_decode, hex_encode, hmac_sha256, hmac_sha256_hex, sha512, verify_hmac_sha256,
    zeroize_bytes, Sha512,
};

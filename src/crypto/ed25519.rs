//! 순수 Rust `std` RFC 8032 Ed25519 디지털 서명 엔진 (외부 크레이트 0개 · 메모리 제로화 적용)

use crate::crypto::sha512::{ct_eq, zeroize_bytes, Sha512};

#[derive(Debug, Clone)]
pub struct Ed25519Keypair {
    pub seed: [u8; 32],
    pub public_key: [u8; 32],
}

impl Drop for Ed25519Keypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const FE_D: Fe = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const FE_D2: Fe = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
];
const FE_I: Fe = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];
const BASE_X: Fe = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const BASE_Y: Fe = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
];
const GROUP_L: [u64; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Self {
        Self { x: FE_ZERO, y: FE_ONE, z: FE_ONE, t: FE_ZERO }
    }
    fn base() -> Self {
        Self { x: BASE_X, y: BASE_Y, z: FE_ONE, t: fe_mul(&BASE_X, &BASE_Y) }
    }
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        let next = (i + 1) % 16;
        o[next] += (c - 1) * if i == 15 { 38 } else { 1 };
        o[i] -= c << 16;
    }
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, b: u8) {
    let c = -(b as i64);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 { o[i] = a[i] + b[i]; }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 { o[i] = a[i] - b[i]; }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = FE_ZERO;
    o.copy_from_slice(&t[..16]);
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe { fe_mul(a, a) }

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 { c = fe_mul(&c, i); }
    }
    c
}

fn fe_pow2523(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = fe_sq(&c);
        if a != 1 { c = fe_mul(&c, i); }
    }
    c
}

fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = (s[2 * i] as i64) + ((s[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_to_bytes(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = FE_ZERO;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = ((m[15] >> 16) & 1) as u8;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn fe_is_neg(n: &Fe) -> u8 { fe_to_bytes(n)[0] & 1 }

fn point_cswap(p: &mut Point, q: &mut Point, b: u8) {
    fe_cswap(&mut p.x, &mut q.x, b);
    fe_cswap(&mut p.y, &mut q.y, b);
    fe_cswap(&mut p.z, &mut q.z, b);
    fe_cswap(&mut p.t, &mut q.t, b);
}

fn point_add(p: &Point, q: &Point) -> Point {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.x, &p.y), &fe_add(&q.x, &q.y));
    let c = fe_mul(&fe_mul(&p.t, &q.t), &FE_D2);
    let d_half = fe_mul(&p.z, &q.z);
    let d = fe_add(&d_half, &d_half);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    Point { x: fe_mul(&e, &f), y: fe_mul(&h, &g), t: fe_mul(&e, &h), z: fe_mul(&g, &f) }
}

fn scalar_mul(q: &Point, s: &[u8; 32]) -> Point {
    let mut p = Point::identity();
    let mut q_acc = *q;
    for i in (0..=255).rev() {
        let b = (s[i >> 3] >> (i & 7)) & 1;
        point_cswap(&mut p, &mut q_acc, b);
        q_acc = point_add(&q_acc, &p);
        p = point_add(&p, &p);
        point_cswap(&mut p, &mut q_acc, b);
    }
    p
}

fn scalar_mul_base(s: &[u8; 32]) -> Point { scalar_mul(&Point::base(), s) }

fn point_compress(p: &Point) -> [u8; 32] {
    let zi = fe_inv(&p.z);
    let tx = fe_mul(&p.x, &zi);
    let ty = fe_mul(&p.y, &zi);
    let mut r = fe_to_bytes(&ty);
    r[31] ^= fe_is_neg(&tx) << 7;
    r
}

fn point_decompress(s: &[u8; 32]) -> Option<Point> {
    let y = fe_from_bytes(s);
    let z = FE_ONE;
    let u = fe_sub(&fe_sq(&y), &FE_ONE);
    let v = fe_add(&fe_mul(&fe_sq(&y), &FE_D), &FE_ONE);
    let v3 = fe_mul(&fe_sq(&v), &v);
    let v7 = fe_mul(&fe_sq(&v3), &v);
    let mut x = fe_mul(&fe_mul(&u, &v3), &fe_pow2523(&fe_mul(&u, &v7)));
    if fe_to_bytes(&fe_sub(&fe_mul(&fe_sq(&x), &v), &u)) != [0u8; 32] {
        x = fe_mul(&x, &FE_I);
        if fe_to_bytes(&fe_sub(&fe_mul(&fe_sq(&x), &v), &u)) != [0u8; 32] {
            return None;
        }
    }
    if fe_is_neg(&x) != (s[31] >> 7) {
        x = fe_sub(&FE_ZERO, &x);
    }
    Some(Point { x, y, z, t: fe_mul(&x, &y) })
}

fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..=63).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * (GROUP_L[j - (i - 32)] as i64);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * (GROUP_L[j] as i64);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * (GROUP_L[j] as i64);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        out[i] = (x[i] & 255) as u8;
    }
    out
}

fn reduce_scalar64(r: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 { x[i] = r[i] as i64; }
    mod_l(&mut x)
}

fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        let l = GROUP_L[i] as u8;
        if s[i] < l { return true; }
        if s[i] > l { return false; }
    }
    false
}

pub fn keypair_from_seed(seed: [u8; 32]) -> Ed25519Keypair {
    let mut h = Sha512::new();
    h.update(&seed);
    let mut digest = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&digest[..32]);
    a[0] &= 248;
    a[31] &= 63;
    a[31] |= 64;
    let pk = point_compress(&scalar_mul_base(&a));
    zeroize_bytes(&mut a);
    zeroize_bytes(&mut digest);
    Ed25519Keypair { seed, public_key: pk }
}

pub fn generate_keypair() -> Result<Ed25519Keypair, String> {
    let mut seed = [0u8; 32];
    fill_os_random(&mut seed)?;
    Ok(keypair_from_seed(seed))
}

/// 이미 도출된 공개키를 재사용하여 2배 빠르게 서명 (`scalar_mul_base` 1회만 수행)
pub fn sign_with_keypair(kp: &Ed25519Keypair, message: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(&kp.seed);
    let mut az = h.finalize();

    let mut a = [0u8; 32];
    a.copy_from_slice(&az[..32]);
    a[0] &= 248;
    a[31] &= 63;
    a[31] |= 64;

    let mut hr = Sha512::new();
    hr.update(&az[32..64]);
    hr.update(message);
    let mut r = reduce_scalar64(&hr.finalize());
    let r_bytes = point_compress(&scalar_mul_base(&r));

    let mut hk = Sha512::new();
    hk.update(&r_bytes);
    hk.update(&kp.public_key);
    hk.update(message);
    let k = reduce_scalar64(&hk.finalize());

    let mut x = [0i64; 64];
    for i in 0..32 { x[i] = r[i] as i64; }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += (k[i] as i64) * (a[j] as i64);
        }
    }
    let s_bytes = mod_l(&mut x);
    zeroize_bytes(&mut a);
    zeroize_bytes(&mut r);
    zeroize_bytes(&mut az);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    sig
}

pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let kp = keypair_from_seed(*seed);
    sign_with_keypair(&kp, message)
}

pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..64]);
    if !scalar_is_canonical(&s_bytes) {
        return false;
    }
    let Some(a_point) = point_decompress(public_key) else { return false; };
    let Some(r_point) = point_decompress(&r_bytes) else { return false; };

    let mut hk = Sha512::new();
    hk.update(&r_bytes);
    hk.update(public_key);
    hk.update(message);
    let k = reduce_scalar64(&hk.finalize());

    let lhs = point_compress(&scalar_mul_base(&s_bytes));
    let rhs = point_compress(&point_add(&r_point, &scalar_mul(&a_point, &k)));
    ct_eq(&lhs, &rhs)
}

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(format!("Windows CSPRNG(BCryptGenRandom) 실패: status=0x{status:08x}"))
    }
}

#[cfg(not(windows))]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("/dev/urandom 열기 실패: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| format!("/dev/urandom 읽기 실패: {e}"))
}

//! Pure safe-Rust RFC 8032 Ed25519 signature creation and verification with SHA-512.
//!
//! Zero external crypto dependencies and zero `unsafe` code; verified against official
//! RFC 8032 Section 7.1 test vectors.

/// 64-byte Ed25519 signature verification over `message` using 32-byte `public_key`.
///
/// Time Complexity:  O(|message| + 256) constant-bound curve operations
/// Space Complexity: O(1) fixed stack buffers
pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some(a_neg) = ge_frombytes_negate_vartime(public_key) else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..]);

    // RFC 8032 requires 0 <= S < L (canonical scalar check prevents signature malleability).
    if !sc_is_canonical(&s_bytes) {
        return false;
    }

    let mut h_input = Vec::with_capacity(64 + message.len());
    h_input.extend_from_slice(&r_bytes);
    h_input.extend_from_slice(public_key);
    h_input.extend_from_slice(message);
    let mut h = sha512(&h_input);
    sc_reduce(&mut h);
    let mut h_scalar = [0u8; 32];
    h_scalar.copy_from_slice(&h[..32]);

    let r_check = ge_double_scalarmult_vartime(&h_scalar, &a_neg, &s_bytes);
    let r_check_bytes = r_check.to_bytes();
    r_check_bytes == r_bytes
}

/// Derives the 32-byte Ed25519 compressed public key from a 32-byte private seed.
pub fn ed25519_public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut az = sha512(seed);
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&az[..32]);
    ge_scalarmult_base(&scalar).to_bytes()
}

/// Signs `message` with a 32-byte Ed25519 seed, returning `(public_key, signature)`.
pub fn sign_ed25519(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let mut az = sha512(seed);
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;

    let mut a_scalar = [0u8; 32];
    a_scalar.copy_from_slice(&az[..32]);
    let pubkey = ge_scalarmult_base(&a_scalar).to_bytes();

    let mut nonce_input = Vec::with_capacity(32 + message.len());
    nonce_input.extend_from_slice(&az[32..64]);
    nonce_input.extend_from_slice(message);
    let mut r_hash = sha512(&nonce_input);
    sc_reduce(&mut r_hash);
    let mut r_scalar = [0u8; 32];
    r_scalar.copy_from_slice(&r_hash[..32]);

    let r_point = ge_scalarmult_base(&r_scalar).to_bytes();

    let mut k_input = Vec::with_capacity(64 + message.len());
    k_input.extend_from_slice(&r_point);
    k_input.extend_from_slice(&pubkey);
    k_input.extend_from_slice(message);
    let mut k_hash = sha512(&k_input);
    sc_reduce(&mut k_hash);
    let mut k_scalar = [0u8; 32];
    k_scalar.copy_from_slice(&k_hash[..32]);

    let s_bytes = sc_muladd(&k_scalar, &a_scalar, &r_scalar);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_point);
    sig[32..].copy_from_slice(&s_bytes);
    (pubkey, sig)
}

// ============================================================================
// SHA-512 (FIPS 180-4)
// ============================================================================

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn sha512(data: &[u8]) -> [u8; 64] {
    let mut state: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];

    let bit_len = (data.len() as u128) * 8;
    let rem = (data.len() + 1) % 128;
    let pad_zeros = if rem <= 112 { 112 - rem } else { 240 - rem };
    let mut padded = Vec::with_capacity(data.len() + 1 + pad_zeros + 16);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(padded.len() + pad_zeros, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(128) {
        let mut w = [0u64; 80];
        for (slot, chunk) in w[..16].iter_mut().zip(block.chunks_exact(8)) {
            *slot = u64::from_be_bytes(chunk.try_into().unwrap_or([0; 8]));
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let deltas = [a, b, c, d, e, f, g, h];
        for (st, d_val) in state.iter_mut().zip(deltas) {
            *st = st.wrapping_add(d_val);
        }
    }

    let mut out = [0u8; 64];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 8..idx * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ============================================================================
// GF(2^255 - 19) Field Arithmetic (16 x 16-bit limbs, TweetNaCl layout)
// ============================================================================

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

// d = -121665 / 121666 mod p
const FE_D: Fe = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
// 2 * d mod p
const FE_D2: Fe = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
];
// Base point X, Y
const FE_BX: Fe = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const FE_BY: Fe = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
];
// sqrt(-1) mod p
const FE_I: Fe = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
    0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i128; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += (a[i] as i128) * (b[j] as i128);
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    for i in 0..16 {
        let val = t[i];
        o[i] = (val & 0xFFFF) as i64;
        let carry = val >> 16;
        if i < 15 {
            t[i + 1] += carry;
        } else {
            o[0] = (o[0] as i128 + 38 * carry) as i64;
        }
    }
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_sel(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_tobytes(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn fe_frombytes(x: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (x[2 * i] as i64) + ((x[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_isnonzero(a: &Fe) -> bool {
    fe_tobytes(a) != [0u8; 32]
}

fn fe_par25519(a: &Fe) -> u8 {
    fe_tobytes(a)[0] & 1
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_pow2523(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = fe_sq(&c);
        if a != 1 {
            c = fe_mul(&c, i);
        }
    }
    c
}

// ============================================================================
// Extended Edwards25519 Group Operations
// ============================================================================

#[derive(Clone, Copy)]
struct Ge {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Ge {
    fn neutral() -> Self {
        Self {
            x: FE_ZERO,
            y: FE_ONE,
            z: FE_ONE,
            t: FE_ZERO,
        }
    }

    fn base() -> Self {
        Self {
            x: FE_BX,
            y: FE_BY,
            z: FE_ONE,
            t: fe_mul(&FE_BX, &FE_BY),
        }
    }

    fn to_bytes(self) -> [u8; 32] {
        let zi = fe_inv(&self.z);
        let tx = fe_mul(&self.x, &zi);
        let ty = fe_mul(&self.y, &zi);
        let mut r = fe_tobytes(&ty);
        r[31] ^= fe_par25519(&tx) << 7;
        r
    }
}

fn ge_add(p: &Ge, q: &Ge) -> Ge {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, &q.t), &FE_D2);
    let mut d = fe_mul(&p.z, &q.z);
    d = fe_add(&d, &d);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    Ge {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

fn ge_cswap(p: &mut Ge, q: &mut Ge, b: u8) {
    let bit = b as i64;
    fe_sel(&mut p.x, &mut q.x, bit);
    fe_sel(&mut p.y, &mut q.y, bit);
    fe_sel(&mut p.z, &mut q.z, bit);
    fe_sel(&mut p.t, &mut q.t, bit);
}

fn ge_scalarmult(q: &Ge, s: &[u8; 32]) -> Ge {
    let mut p = Ge::neutral();
    let mut acc = *q;
    for i in (0..256).rev() {
        let b = (s[i >> 3] >> (i & 7)) & 1;
        ge_cswap(&mut p, &mut acc, b);
        acc = ge_add(&acc, &p);
        p = ge_add(&p, &p);
        ge_cswap(&mut p, &mut acc, b);
    }
    p
}

fn ge_scalarmult_base(s: &[u8; 32]) -> Ge {
    ge_scalarmult(&Ge::base(), s)
}

fn ge_double_scalarmult_vartime(h: &[u8; 32], a_neg: &Ge, s: &[u8; 32]) -> Ge {
    // Computes s*B + h*(-A) = s*B - h*A directly.
    let sb = ge_scalarmult_base(s);
    let ha_neg = ge_scalarmult(a_neg, h);
    ge_add(&sb, &ha_neg)
}

fn ge_frombytes_negate_vartime(s: &[u8; 32]) -> Option<Ge> {
    let y = fe_frombytes(s);
    let y2 = fe_sq(&y);
    let num = fe_sub(&y2, &FE_ONE);
    let den = fe_add(&fe_mul(&y2, &FE_D), &FE_ONE);
    let d3 = fe_mul(&den, &fe_sq(&den));
    let d7 = fe_mul(&den, &fe_sq(&d3));
    let mut x = fe_mul(&fe_mul(&num, &d3), &fe_pow2523(&fe_mul(&num, &d7)));

    let check = fe_sub(&fe_mul(&fe_sq(&x), &den), &num);
    if fe_isnonzero(&check) {
        x = fe_mul(&x, &FE_I);
        let check2 = fe_sub(&fe_mul(&fe_sq(&x), &den), &num);
        if fe_isnonzero(&check2) {
            return None;
        }
    }

    let expected_sign = (s[31] >> 7) & 1;
    if fe_par25519(&x) == expected_sign {
        x = fe_neg(&x);
    }
    let t = fe_mul(&x, &y);
    Some(Ge { x, y, z: FE_ONE, t })
}

// ============================================================================
// Scalar Arithmetic Modulo Group Order L = 2^252 + 27742317777372353535851937790883648493
// ============================================================================

const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

const L_LIMBS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

fn sc_is_canonical(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] < L_BYTES[i] {
            return true;
        }
        if s[i] > L_BYTES[i] {
            return false;
        }
    }
    false
}

fn sc_reduce(h: &mut [u8; 64]) {
    let reduced = reduce_512_mod_l(h);
    h[..32].copy_from_slice(&reduced);
    h[32..].fill(0);
}

fn sc_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut al = [0u64; 4];
    let mut bl = [0u64; 4];
    let mut cl = [0u64; 4];
    for i in 0..4 {
        let off = i * 8;
        al[i] = u64::from_le_bytes(a[off..off + 8].try_into().unwrap_or([0; 8]));
        bl[i] = u64::from_le_bytes(b[off..off + 8].try_into().unwrap_or([0; 8]));
        cl[i] = u64::from_le_bytes(c[off..off + 8].try_into().unwrap_or([0; 8]));
    }

    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let acc = (al[i] as u128) * (bl[j] as u128) + (prod[i + j] as u128) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        if i + 4 < 8 {
            prod[i + 4] = carry as u64;
        }
    }

    let mut add_carry = 0u128;
    for i in 0..8 {
        let c_limb = if i < 4 { cl[i] as u128 } else { 0 };
        let sum = (prod[i] as u128) + c_limb + add_carry;
        prod[i] = sum as u64;
        add_carry = sum >> 64;
    }

    let mut buf = [0u8; 64];
    for (i, word) in prod.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    reduce_512_mod_l(&buf)
}

fn reduce_512_mod_l(x: &[u8; 64]) -> [u8; 32] {
    // 5-limb accumulator covers 253-bit L + shift bit cleanly without overflow.
    let mut rem = [0u64; 5];
    for byte_idx in (0..64).rev() {
        let byte = x[byte_idx];
        for bit in (0..8).rev() {
            let incoming = ((byte >> bit) & 1) as u64;
            let mut c = incoming;
            for limb in &mut rem {
                let next_c = *limb >> 63;
                *limb = (*limb << 1) | c;
                c = next_c;
            }
            if ge_l(&rem) {
                sub_l(&mut rem);
            }
        }
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&rem[i].to_le_bytes());
    }
    out
}

fn ge_l(rem: &[u64; 5]) -> bool {
    if rem[4] > 0 {
        return true;
    }
    for i in (0..4).rev() {
        if rem[i] > L_LIMBS[i] {
            return true;
        }
        if rem[i] < L_LIMBS[i] {
            return false;
        }
    }
    true
}

fn sub_l(rem: &mut [u64; 5]) {
    let mut borrow = 0u128;
    for i in 0..4 {
        let lhs = rem[i] as u128;
        let rhs = (L_LIMBS[i] as u128) + borrow;
        if lhs >= rhs {
            rem[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            rem[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
    rem[4] = rem[4].wrapping_sub(borrow as u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc8032_official_ed25519_test_vectors_sign_and_verify() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let sk1: [u8; 32] =
            decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk1: [u8; 32] =
            decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1: [u8; 64] = decode_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        let (derived_pk1, signed1) = sign_ed25519(&sk1, b"");
        assert_eq!(derived_pk1, pk1);
        assert_eq!(signed1, sig1);
        assert!(verify_ed25519(&pk1, b"", &sig1));
        assert!(!verify_ed25519(&pk1, b"tampered", &sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let sk2: [u8; 32] =
            decode_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk2: [u8; 32] =
            decode_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig2: [u8; 64] = decode_hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        let (derived_pk2, signed2) = sign_ed25519(&sk2, &[0x72]);
        assert_eq!(derived_pk2, pk2);
        assert_eq!(signed2, sig2);
        assert!(verify_ed25519(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let sk3: [u8; 32] =
            decode_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let pk3: [u8; 32] =
            decode_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let sig3: [u8; 64] = decode_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        let (derived_pk3, signed3) = sign_ed25519(&sk3, &[0xaf, 0x82]);
        assert_eq!(derived_pk3, pk3);
        assert_eq!(signed3, sig3);
        assert!(verify_ed25519(&pk3, &[0xaf, 0x82], &sig3));

        let mut bad_sig = sig3;
        bad_sig[0] ^= 0x01;
        assert!(!verify_ed25519(&pk3, &[0xaf, 0x82], &bad_sig));
    }
}

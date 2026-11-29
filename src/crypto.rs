//! SHA-256 and ECDSA over secp256k1, written from scratch (no crypto libraries).

pub type Hash = [u8; 32];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> Hash {
    let mut h: [u32; 8] =
        [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend((data.len() as u64 * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..64 {
            w[i] = if i < 16 {
                u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap())
            } else {
                let (a, b) = (w[i - 15], w[i - 2]);
                let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
                let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
                w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1)
            };
        }
        let mut v = h;
        for i in 0..64 {
            let [a, b, c, d, e, f, g, hh] = v;
            let t1 = hh
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    h.map(u32::to_be_bytes).concat().try_into().unwrap()
}

/// 256-bit unsigned integer: four u64 limbs, most significant first,
/// so the built-in array comparison (`<`, `>=`) is numeric comparison.
type U = [u64; 4];
const ONE: U = [0, 0, 0, 1];

// secp256k1: y^2 = x^3 + 7 over the prime field P; G is the generator, N its (prime) order.
const P: U = [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFEFFFFFC2F];
const N: U = [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE, 0xBAAEDCE6AF48A03B, 0xBFD25E8CD0364141];
const G: Point = Some((
    [0x79BE667EF9DCBBAC, 0x55A06295CE870B07, 0x029BFCDB2DCE28D9, 0x59F2815B16F81798],
    [0x483ADA7726A3C465, 0x5DA4FBFC0E1108A8, 0xFD17B448A6855419, 0x9C47D08FFB10D4B8],
));

fn add(a: U, b: U) -> (U, bool) {
    let (mut r, mut carry) = ([0; 4], 0u128);
    for i in (0..4).rev() {
        let s = a[i] as u128 + b[i] as u128 + carry;
        (r[i], carry) = (s as u64, s >> 64);
    }
    (r, carry == 1)
}

fn sub(a: U, b: U) -> (U, bool) {
    let (mut r, mut borrow) = ([0; 4], 0i128);
    for i in (0..4).rev() {
        let d = a[i] as i128 - b[i] as i128 - borrow;
        (r[i], borrow) = (d as u64, (d < 0) as i128);
    }
    (r, borrow == 1)
}

fn add_mod(a: U, b: U, m: U) -> U {
    let (s, carry) = add(a, b);
    if carry || s >= m { sub(s, m).0 } else { s }
}

fn sub_mod(a: U, b: U, m: U) -> U {
    let (d, borrow) = sub(a, b);
    if borrow { add(d, m).0 } else { d }
}

/// Full 512-bit product as (high 256 bits, low 256 bits).
fn mul(a: U, b: U) -> (U, U) {
    let mut r = [0u64; 8];
    for i in (0..4).rev() {
        let mut carry = 0u128;
        for j in (0..4).rev() {
            let t = a[i] as u128 * b[j] as u128 + r[i + j + 1] as u128 + carry;
            (r[i + j + 1], carry) = (t as u64, t >> 64);
        }
        r[i] = carry as u64;
    }
    ([r[0], r[1], r[2], r[3]], [r[4], r[5], r[6], r[7]])
}

/// a * b mod m, for m > 2^255 (true for P and N). Since 2^256 = 2^256 - m (mod m),
/// the high half is repeatedly folded into the low half until it is zero.
fn mul_mod(a: U, b: U, m: U) -> U {
    let ((mut hi, mut lo), c) = (mul(a, b), sub([0; 4], m).0);
    while hi != [0; 4] {
        let (h, l) = mul(hi, c);
        let (l, carry) = add(lo, l);
        (hi, lo) = (add(h, [0, 0, 0, carry as u64]).0, l);
    }
    if lo >= m { sub(lo, m).0 } else { lo }
}

/// Bit i of x, counting from the most significant bit.
fn bit(x: U, i: usize) -> bool {
    x[i / 64] >> (63 - i % 64) & 1 == 1
}

/// Modular inverse by Fermat's little theorem: a^(m-2) mod m (m is prime).
fn inv(a: U, m: U) -> U {
    let (e, mut r) = (sub(m, [0, 0, 0, 2]).0, ONE);
    for i in 0..256 {
        r = mul_mod(r, r, m);
        if bit(e, i) {
            r = mul_mod(r, a, m);
        }
    }
    r
}

/// Curve point in affine coordinates; None is the point at infinity.
type Point = Option<(U, U)>;

fn point_add(p: Point, q: Point) -> Point {
    let ((x1, y1), (x2, y2)) = match (p, q) {
        (Some(p), Some(q)) => (p, q),
        (None, r) | (r, None) => return r,
    };
    let slope = if x1 == x2 {
        if y1 != y2 {
            return None; // P + (-P)
        }
        let three_x2 = mul_mod([0, 0, 0, 3], mul_mod(x1, x1, P), P);
        mul_mod(three_x2, inv(add_mod(y1, y1, P), P), P) // tangent: 3x^2 / 2y
    } else {
        mul_mod(sub_mod(y2, y1, P), inv(sub_mod(x2, x1, P), P), P) // chord: dy / dx
    };
    let x3 = sub_mod(sub_mod(mul_mod(slope, slope, P), x1, P), x2, P);
    Some((x3, sub_mod(mul_mod(slope, sub_mod(x1, x3, P), P), y1, P)))
}

/// k * p by double-and-add.
fn point_mul(k: U, p: Point) -> Point {
    let mut r = None;
    for i in 0..256 {
        r = point_add(r, r);
        if bit(k, i) {
            r = point_add(r, p);
        }
    }
    r
}

fn to_u(b: &[u8]) -> U {
    std::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

fn to_bytes(x: U) -> [u8; 32] {
    x.map(u64::to_be_bytes).concat().try_into().unwrap()
}

/// 64-byte public key (x || y) or signature (r || s).
fn pair(a: U, b: U) -> [u8; 64] {
    [to_bytes(a), to_bytes(b)].concat().try_into().unwrap()
}

/// A wallet key pair. The public key doubles as the address coins are sent to.
pub struct Key {
    secret: U,
    pub public: [u8; 64],
}

impl Key {
    pub fn new(secret: Hash) -> Key {
        let secret = mul_mod(to_u(&secret), ONE, N);
        let (x, y) = point_mul(secret, G).expect("secret must not be zero");
        Key { secret, public: pair(x, y) }
    }

    /// ECDSA signature (r, s). The nonce k = SHA-256(secret || msg) is deterministic,
    /// so it never repeats for different messages and needs no random number generator.
    pub fn sign(&self, msg: &Hash) -> [u8; 64] {
        let k = mul_mod(to_u(&sha256(&[to_bytes(self.secret), *msg].concat())), ONE, N);
        let r = mul_mod(point_mul(k, G).unwrap().0, ONE, N);
        let z = mul_mod(to_u(msg), ONE, N);
        let s = mul_mod(inv(k, N), add_mod(z, mul_mod(r, self.secret, N), N), N);
        pair(r, s)
    }
}

/// ECDSA verification: valid if x(z/s * G + r/s * Q) = r (mod N).
pub fn verify(public: &[u8; 64], msg: &Hash, sig: &[u8; 64]) -> bool {
    let (r, s) = (to_u(&sig[..32]), to_u(&sig[32..]));
    if r == [0; 4] || s == [0; 4] || r >= N || s >= N {
        return false;
    }
    let (z, w) = (mul_mod(to_u(msg), ONE, N), inv(s, N));
    let q = Some((to_u(&public[..32]), to_u(&public[32..])));
    match point_add(point_mul(mul_mod(z, w, N), G), point_mul(mul_mod(r, w, N), q)) {
        Some((x, _)) => mul_mod(x, ONE, N) == r,
        None => false,
    }
}

/// 32 random bytes for a new private key, taken from the OS-seeded keys of std's RandomState.
pub fn random_secret() -> Hash {
    use std::hash::BuildHasher;
    let state = std::collections::hash_map::RandomState::new();
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    sha256(&[state.hash_one(time).to_le_bytes(), state.hash_one(time + 1).to_le_bytes()].concat())
}

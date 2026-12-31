//! SHA-256 (cache keys, c2.dll's identity) and SHA-1 (short names of composed units and IL files).
//! No crate of the workspace has them, and the two are short.

fn pad(len: usize, tail: &[u8]) -> Vec<u8> {
    let mut v = tail.to_vec();
    v.push(0x80);
    while v.len() % 64 != 56 {
        v.push(0);
    }
    v.extend((len as u64 * 8).to_be_bytes());
    v
}

fn word(b: &[u8], k: usize) -> u32 {
    u32::from_be_bytes([b[4 * k], b[4 * k + 1], b[4 * k + 2], b[4 * k + 3]])
}

fn hex(h: &[u32]) -> String {
    h.iter().map(|x| format!("{:08x}", x)).collect()
}

/// The first 32 bits of the fractional parts of the first 64 primes' cube roots.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// A SHA-256 that is given its input in pieces.
pub struct Sha256 {
    h: [u32; 8],
    buf: Vec<u8>,
    len: usize,
}

impl Default for Sha256 {
    fn default() -> Self {
        let h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        Sha256 { h, buf: vec![], len: 0 }
    }
}

impl Sha256 {
    fn block(h: &mut [u32; 8], b: &[u8]) {
        let mut w = [0u32; 64];
        for (k, x) in w.iter_mut().enumerate().take(16) {
            *x = word(b, k);
        }
        for k in 16..64 {
            let s0 = w[k - 15].rotate_right(7) ^ w[k - 15].rotate_right(18) ^ (w[k - 15] >> 3);
            let s1 = w[k - 2].rotate_right(17) ^ w[k - 2].rotate_right(19) ^ (w[k - 2] >> 10);
            w[k] = w[k - 16].wrapping_add(s0).wrapping_add(w[k - 7]).wrapping_add(s1);
        }
        let mut v = *h;
        for k in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[k]).wrapping_add(w[k]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let t2 = s0.wrapping_add((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for (x, y) in h.iter_mut().zip(v) {
            *x = x.wrapping_add(y);
        }
    }

    pub fn update(&mut self, b: impl AsRef<[u8]>) -> &mut Self {
        let mut b = b.as_ref();
        self.len += b.len();
        if !self.buf.is_empty() {
            let n = (64 - self.buf.len()).min(b.len());
            self.buf.extend(&b[..n]);
            b = &b[n..];
            if self.buf.len() < 64 {
                return self;
            }
            Self::block(&mut self.h, &self.buf);
            self.buf.clear();
        }
        let whole = b.chunks_exact(64);
        self.buf.extend(whole.remainder());
        whole.for_each(|c| Self::block(&mut self.h, c));
        self
    }

    pub fn hex(mut self) -> String {
        for c in pad(self.len, &self.buf).chunks_exact(64) {
            Self::block(&mut self.h, c);
        }
        hex(&self.h)
    }
}

pub fn sha256(b: impl AsRef<[u8]>) -> String {
    let mut h = Sha256::default();
    h.update(b);
    h.hex()
}

pub fn sha1(b: impl AsRef<[u8]>) -> String {
    let b = b.as_ref();
    let cut = b.len() / 64 * 64;
    let tail = pad(b.len(), &b[cut..]);
    let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    for c in b[..cut].chunks_exact(64).chain(tail.chunks_exact(64)) {
        let mut w = [0u32; 80];
        for k in 0..80 {
            w[k] = if k < 16 { word(c, k) } else { (w[k - 3] ^ w[k - 8] ^ w[k - 14] ^ w[k - 16]).rotate_left(1) };
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (k, x) in w.iter().enumerate() {
            let (f, q) = match k / 20 {
                0 => ((b & c) | (!b & d), 0x5a827999),
                1 => (b ^ c ^ d, 0x6ed9eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(q).wrapping_add(*x);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    hex(&h)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_answers() {
        assert_eq!(sha256(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha1("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        let a = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".repeat(9);
        for cut in [0, 1, 55, 63, 64, 65, 200] {
            let mut h = Sha256::default();
            h.update(&a[..cut]).update(&a[cut..]);
            assert_eq!(h.hex(), sha256(&a));
        }
        assert_eq!(sha1("a".repeat(64)), "0098ba824b5c16427bd7a1122a5a442a25ec644d");
    }
}

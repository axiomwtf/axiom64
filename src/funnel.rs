const ODD: u64 = 0x9E37_79B9_7F4A_7C15;
const RC_MUL: u64 = 0xA07_61D6_478B_D642F;
const STAGE2_ROUNDS: usize = 10;
const STAGE3_ROUNDS: usize = 6;
const SCRATCH_WORDS: usize = 32 * 1024;
const SCRATCH_MASK: u64 = (SCRATCH_WORDS - 1) as u64;
const SCRATCH_READS: usize = 1024;

#[must_use]
fn round_const(r: usize) -> u64 {
    ((r as u64) + 1).wrapping_mul(RC_MUL) ^ ODD
}

fn core12_round(s: &mut [u64; 12], r: usize) {
    let rc = round_const(r);
    for j in 0..12 {
        let b = s[(j + 1) % 12];
        let mut t = s[j].wrapping_add(b).rotate_left(31);
        t ^= s[(j + 5) % 12].rotate_left(17);
        t = t.rotate_left((b as u32) % 64);
        t = t.wrapping_mul(ODD);
        t ^= rc ^ (j as u64).wrapping_mul(RC_MUL);
        s[j] = t;
    }
    s.rotate_left(3);
}

fn core6_round(h: &mut [u64; 6], r: usize) {
    let rc = round_const(r.wrapping_add(37));
    for j in 0..6 {
        let b = h[(j + 1) % 6];
        let mut t = h[j].wrapping_add(b).rotate_left(13);
        t ^= h[(j + 3) % 6].rotate_left(41);
        t = t.rotate_left((b as u32) % 64);
        t = t.wrapping_mul(ODD);
        t ^= rc ^ (j as u64).wrapping_mul(RC_MUL);
        h[j] = t;
    }
    h.rotate_left(2);
}

fn absorb(pool: &[u64; 64], s: &mut [u64; 12]) {
    for (i, p) in pool.iter().enumerate() {
        let j = i % 12;
        s[j] = s[j].rotate_left(17) ^ *p;
        s[j] = s[j].wrapping_add(p.rotate_left(31)).wrapping_add((i as u64) | 1);
        s[j] = s[j].wrapping_mul(ODD);
        if i % 12 == 11 {
            s.rotate_left(5);
        }
    }
}

fn scratchpad(s: &mut [u64; 12]) {
    thread_local! {
        static TABLE: std::cell::RefCell<Vec<u64>> =
            std::cell::RefCell::new(vec![0u64; SCRATCH_WORDS]);
    }
    TABLE.with_borrow_mut(|table| {
        scratchpad_walk(s, table);
    });
}

fn scratchpad_walk(s: &mut [u64; 12], table: &mut [u64]) {
    let mut a = s[0] ^ 0x243F_6A88_85A3_08D3;
    let mut b = s[1] ^ 0x1319_8A2E_0370_7344;
    let mut c = s[2] ^ 0xA409_3822_299F_31D0;
    let mut d = s[3] ^ 0x082E_FA98_EC4E_6C89;
    for chunk in table.chunks_mut(4) {
        a = a.wrapping_mul(ODD) ^ b.rotate_left(31) ^ s[5];
        b = b.wrapping_mul(RC_MUL) ^ c.rotate_left(17) ^ s[9];
        c = c.wrapping_mul(0xC2B2_AE3D_27D4_EB4F) ^ d.rotate_left(23) ^ s[6];
        d = d.wrapping_mul(0x1656_67B1_9E37_79F9) ^ a.rotate_left(29) ^ s[10];
        chunk[0] = a;
        chunk[1] = b;
        chunk[2] = c;
        chunk[3] = d;
    }
    let mut addr = s[0];
    for i in 0..SCRATCH_READS {
        let v = table[(addr & SCRATCH_MASK) as usize];
        addr = v ^ addr.rotate_left(23) ^ (i as u64).wrapping_mul(ODD);
        s[(i * 7) % 12] ^= v;
        table[((addr >> 29) & SCRATCH_MASK) as usize] ^= addr.rotate_left(13);
    }
    for (j, slot) in s.iter_mut().enumerate() {
        *slot = slot.wrapping_add(table[(j * 2731 + (slot.rotate_left(7) & SCRATCH_MASK) as usize) % SCRATCH_WORDS]);
    }
}

#[must_use]
pub fn derive(pool: &[u64; 64]) -> u64 {
    let mut s = [0u64; 12];
    absorb(pool, &mut s);
    for r in 0..STAGE2_ROUNDS {
        core12_round(&mut s, r);
    }
    scratchpad(&mut s);
    let mut h = [0u64; 6];
    for (i, slot) in h.iter_mut().enumerate() {
        *slot = s[2 * i].wrapping_add(s[2 * i + 1].rotate_left(43)) ^ s[(2 * i + 3) % 12].rotate_left(11);
    }
    for r in 0..STAGE3_ROUNDS {
        core6_round(&mut h, r);
    }
    let mut k = h[0];
    for (i, v) in h.iter().enumerate().skip(1) {
        k = (k ^ v.rotate_left((i as u32) * 13 + 7)).wrapping_mul(ODD);
        k ^= k.rotate_left(29);
    }
    k
}

#[must_use]
pub fn derive_scaled(pool: &[u64; 64], bits: u32) -> u64 {
    derive(pool) & (1u64.checked_shl(bits).unwrap_or(0)).wrapping_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool_from_seed(seed: u64) -> [u64; 64] {
        let mut pool = [0u64; 64];
        let mut x = seed | 1;
        for slot in &mut pool {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *slot = x;
        }
        pool
    }

    #[test]
    fn deterministic() {
        let p = pool_from_seed(1);
        assert_eq!(derive(&p), derive(&p));
        let q = pool_from_seed(2);
        assert_ne!(derive(&p), derive(&q));
    }

    #[test]
    fn avalanche() {
        let p = pool_from_seed(3);
        let mut q = p;
        q[17] = q[17].rotate_left(1);
        let a = derive(&p);
        let b = derive(&q);
        assert_ne!(a, b);
        let mut r = p;
        r[17] ^= 1;
        let c = derive(&p);
        let d = derive(&r);
        let diff = (c ^ d).count_ones();
        assert!(diff >= 16, "single input flip changed only {diff} output bits");
    }

    #[test]
    fn scaled_masks_to_n_bits() {
        let p = pool_from_seed(4);
        for bits in [1u32, 8, 16, 32] {
            let v = derive_scaled(&p, bits);
            if bits < 64 {
                assert_eq!(v >> bits, 0, "derive_scaled({bits}) must mask to {bits} bits");
            }
        }
    }
}

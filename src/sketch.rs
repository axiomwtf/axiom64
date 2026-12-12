const EXPAND_MUL: u64 = 0x9E37_79B9_7F4A_7C15;
const EXPAND_XOR: u64 = 0xA07_61D6_478B_D642F;

#[must_use]
pub fn sketch(pool: &[u64; 64]) -> u64 {
    let mut sk = 0u64;
    for (i, lane) in pool.iter().enumerate() {
        let verdict = u64::from(lane.count_ones() > 32);
        sk |= verdict << i;
    }
    sk
}

#[must_use]
pub fn expand(sk: u64) -> [u64; 64] {
    let mut pool = [0u64; 64];
    for (i, lane) in pool.iter_mut().enumerate() {
        *lane = sk
            .rotate_left(i as u32)
            .wrapping_mul(EXPAND_MUL.wrapping_add(i as u64) | 1)
            ^ (i as u64).wrapping_mul(EXPAND_XOR)
            ^ EXPAND_XOR.rotate_left((i as u32) * 7 + 3);
    }
    pool
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn majority_verdict() {
        let mut pool = [0u64; 64];
        pool[0] = u64::MAX;
        pool[1] = 0;
        pool[2] = (1 << 33) - 1;
        let sk = sketch(&pool);
        assert_eq!(sk & 0b111, 0b101);
    }

    #[test]
    fn expand_deterministic_and_spread() {
        let a = expand(0x0123_4567_89AB_CDEF);
        let b = expand(0x0123_4567_89AB_CDEF);
        assert_eq!(a, b);
        let c = expand(0x0123_4567_89AB_CDEF ^ (1 << 63));
        let diff = a.iter().zip(c.iter()).map(|(x, y)| (x ^ y).count_ones()).sum::<u32>();
        assert!(a.iter().zip(c.iter()).all(|(x, y)| x != y), "every expanded word must change");
        assert!(diff >= 512, "expand avalanche too weak: {diff}");
    }
}

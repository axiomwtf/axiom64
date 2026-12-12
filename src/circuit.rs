pub const CONST_FALSE: u32 = u32::MAX;
pub const CONST_TRUE: u32 = u32::MAX - 1;
pub const NUM_INPUTS: usize = 64;

const IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];
const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];
const BLOCK_LEN: u32 = 19;
const FLAGS: u32 = 1 | 2 | 8;

pub const KEY_DOMAIN: &[u8; 11] = b"axiom64.key";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Xor(u32, u32),
    And(u32, u32),
}

pub struct Circuit {
    pub ops: Vec<Op>,
    pub num_ands: usize,
    pub output: u32,
}

fn wire(op_index: usize) -> u32 {
    (NUM_INPUTS + op_index) as u32
}

struct Builder {
    ops: Vec<Op>,
    num_ands: usize,
}

impl Builder {
    fn new() -> Self {
        Builder { ops: Vec::new(), num_ands: 0 }
    }

    fn xor(&mut self, a: u32, b: u32) -> u32 {
        if a == CONST_FALSE {
            return b;
        }
        if b == CONST_FALSE {
            return a;
        }
        if a == b {
            return CONST_FALSE;
        }
        if a == CONST_TRUE {
            return self.not(b);
        }
        if b == CONST_TRUE {
            return self.not(a);
        }
        self.ops.push(Op::Xor(a, b));
        wire(self.ops.len() - 1)
    }

    fn not(&mut self, a: u32) -> u32 {
        match a {
            CONST_TRUE => CONST_FALSE,
            CONST_FALSE => CONST_TRUE,
            v => {
                self.ops.push(Op::Xor(v, CONST_TRUE));
                wire(self.ops.len() - 1)
            }
        }
    }

    fn and(&mut self, a: u32, b: u32) -> u32 {
        if a == CONST_FALSE || b == CONST_FALSE {
            return CONST_FALSE;
        }
        if a == CONST_TRUE {
            return b;
        }
        if b == CONST_TRUE {
            return a;
        }
        if a == b {
            return a;
        }
        self.ops.push(Op::And(a, b));
        self.num_ands += 1;
        wire(self.ops.len() - 1)
    }
}

pub type Word = [u32; 32];

fn const_word(v: u32) -> Word {
    let mut w = [CONST_FALSE; 32];
    for (i, slot) in w.iter_mut().enumerate() {
        if (v >> i) & 1 == 1 {
            *slot = CONST_TRUE;
        }
    }
    w
}

fn xor_w(b: &mut Builder, a: &Word, c: &Word) -> Word {
    let mut out = [CONST_FALSE; 32];
    for i in 0..32 {
        out[i] = b.xor(a[i], c[i]);
    }
    out
}


fn rotl_w(w: &Word, n: u32) -> Word {
    let mut out = [CONST_FALSE; 32];
    for i in 0..32 {
        out[i] = w[((i as u32 + 32 - n) % 32) as usize];
    }
    out
}

fn rotr_w(w: &Word, n: u32) -> Word {
    rotl_w(w, 32 - n)
}

fn add_w(b: &mut Builder, a: &Word, c: &Word) -> Word {
    let mut out = [CONST_FALSE; 32];
    let t0 = b.xor(a[0], c[0]);
    out[0] = t0;
    let mut carry = b.and(a[0], c[0]);
    for i in 1..32 {
        let t = b.xor(a[i], c[i]);
        out[i] = b.xor(t, carry);
        let c1 = b.and(a[i], c[i]);
        let c2 = b.and(carry, t);
        carry = b.xor(c1, c2);
    }
    out
}

fn g(b: &mut Builder, st: &mut [Word; 16], ai: usize, bi: usize, ci: usize, di: usize, mx: &Word, my: &Word) {
    let ab = add_w(b, &st[ai], &st[bi]);
    let t = add_w(b, &ab, mx);
    st[ai] = t;
    st[di] = rotr_w(&xor_w(b, &st[di], &st[ai]), 16);
    st[ci] = add_w(b, &st[ci], &st[di]);
    st[bi] = rotr_w(&xor_w(b, &st[bi], &st[ci]), 12);
    let ab2 = add_w(b, &st[ai], &st[bi]);
    let t2 = add_w(b, &ab2, my);
    st[ai] = t2;
    st[di] = rotr_w(&xor_w(b, &st[di], &st[ai]), 8);
    st[ci] = add_w(b, &st[ci], &st[di]);
    st[bi] = rotr_w(&xor_w(b, &st[bi], &st[ci]), 7);
}

fn block_bytes() -> [u8; 64] {
    let mut block = [0u8; 64];
    block[..KEY_DOMAIN.len()].copy_from_slice(KEY_DOMAIN);
    block
}

pub fn build_preimage(y: &[u8; 32]) -> Circuit {
    let mut b = Builder::new();
    let block = block_bytes();
    let mut m: [Word; 16] = [const_word(0); 16];
    for wi in 0..16 {
        for bit in 0..32 {
            let byte_idx = wi * 4 + bit / 8;
            let bit_idx = bit % 8;
            if (11..19).contains(&byte_idx) {
                m[wi][bit] = ((byte_idx - 11) * 8 + bit_idx) as u32;
            } else {
                m[wi][bit] = if (block[byte_idx] >> bit_idx) & 1 == 1 {
                    CONST_TRUE
                } else {
                    CONST_FALSE
                };
            }
        }
    }
    let mut st: [Word; 16] = [const_word(0); 16];
    for i in 0..8 {
        st[i] = const_word(IV[i]);
    }
    st[8] = const_word(IV[0]);
    st[9] = const_word(IV[1]);
    st[10] = const_word(IV[2]);
    st[11] = const_word(IV[3]);
    st[12] = const_word(0);
    st[13] = const_word(0);
    st[14] = const_word(BLOCK_LEN);
    st[15] = const_word(FLAGS);
    run_rounds(&mut b, &mut st, &m, 7);
    let mut cmp = [CONST_TRUE; 256];
    for i in 0..8 {
        let out = xor_w(&mut b, &st[i], &st[i + 8]);
        for bit in 0..32 {
            let byte_idx = i * 4 + bit / 8;
            let bit_idx = bit % 8;
            let y_bit = (y[byte_idx] >> bit_idx) & 1 == 1;
            let d = if y_bit { out[bit] } else { b.not(out[bit]) };
            cmp[i * 32 + bit] = d;
        }
    }
    let mut acc = cmp[0];
    for d in cmp.iter().skip(1) {
        acc = b.and(acc, *d);
    }
    Circuit { ops: b.ops, num_ands: b.num_ands, output: acc }
}

#[must_use]
pub fn eval_scalar(c: &Circuit, inputs: &[bool; NUM_INPUTS]) -> bool {
    let mut vals: Vec<bool> = Vec::with_capacity(NUM_INPUTS + c.ops.len());
    vals.extend_from_slice(inputs);
    for op in &c.ops {
        let v = match *op {
            Op::Xor(a, b) => get(&vals, a) ^ get(&vals, b),
            Op::And(a, b) => get(&vals, a) & get(&vals, b),
        };
        vals.push(v);
    }
    match c.output {
        CONST_FALSE => false,
        CONST_TRUE => true,
        w => vals[w as usize],
    }
}

fn get(vals: &[bool], w: u32) -> bool {
    match w {
        CONST_FALSE => false,
        CONST_TRUE => true,
        v => vals[v as usize],
    }
}

pub fn and_gate_indices(c: &Circuit) -> Vec<usize> {
    c.ops
        .iter()
        .enumerate()
        .filter(|(_, op)| matches!(op, Op::And(_, _)))
        .map(|(i, _)| i)
        .collect()
}

fn run_rounds(b: &mut Builder, st: &mut [Word; 16], m: &[Word; 16], rounds: usize) {
    for r in 0..rounds {
        let mx: [Word; 16] = std::array::from_fn(|k| m[MSG_SCHEDULE[r][k]]);
        g(b, st, 0, 4, 8, 12, &mx[0], &mx[1]);
        g(b, st, 1, 5, 9, 13, &mx[2], &mx[3]);
        g(b, st, 2, 6, 10, 14, &mx[4], &mx[5]);
        g(b, st, 3, 7, 11, 15, &mx[6], &mx[7]);
        g(b, st, 0, 5, 10, 15, &mx[8], &mx[9]);
        g(b, st, 1, 6, 11, 12, &mx[10], &mx[11]);
        g(b, st, 2, 7, 8, 13, &mx[12], &mx[13]);
        g(b, st, 3, 4, 9, 14, &mx[14], &mx[15]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg_words() -> [Word; 16] {
        let block = block_bytes();
        let mut m: [Word; 16] = [const_word(0); 16];
        for wi in 0..16 {
            for bit in 0..32 {
                let byte_idx = wi * 4 + bit / 8;
                let bit_idx = bit % 8;
                m[wi][bit] = if (11..19).contains(&byte_idx) {
                    ((byte_idx - 11) * 8 + bit_idx) as u32
                } else if (block[byte_idx] >> bit_idx) & 1 == 1 {
                    CONST_TRUE
                } else {
                    CONST_FALSE
                };
            }
        }
        m
    }

    fn initial_state() -> [Word; 16] {
        let mut st: [Word; 16] = [const_word(0); 16];
        for i in 0..8 { st[i] = const_word(IV[i]); }
        st[8] = const_word(IV[0]);
        st[9] = const_word(IV[1]);
        st[10] = const_word(IV[2]);
        st[11] = const_word(IV[3]);
        st[12] = const_word(0);
        st[13] = const_word(0);
        st[14] = const_word(BLOCK_LEN);
        st[15] = const_word(FLAGS);
        st
    }

    fn scalar_states(key: u64) -> Vec<[u32; 16]> {
        let mut block = [0u8; 64];
        block[..11].copy_from_slice(KEY_DOMAIN);
        block[11..19].copy_from_slice(&key.to_le_bytes());
        let mut m = [0u32; 16];
        for i in 0..16 { m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap()); }
        let mut st = [0u32; 16];
        st[..8].copy_from_slice(&IV);
        st[8] = IV[0]; st[9] = IV[1]; st[10] = IV[2]; st[11] = IV[3];
        st[14] = BLOCK_LEN; st[15] = FLAGS;
        let mut out = vec![st];
        for r in 0..7 {
            let mx = |k: usize| m[MSG_SCHEDULE[r][k]];
            g32(&mut st, 0, 4, 8, 12, mx(0), mx(1));
            g32(&mut st, 1, 5, 9, 13, mx(2), mx(3));
            g32(&mut st, 2, 6, 10, 14, mx(4), mx(5));
            g32(&mut st, 3, 7, 11, 15, mx(6), mx(7));
            g32(&mut st, 0, 5, 10, 15, mx(8), mx(9));
            g32(&mut st, 1, 6, 11, 12, mx(10), mx(11));
            g32(&mut st, 2, 7, 8, 13, mx(12), mx(13));
            g32(&mut st, 3, 4, 9, 14, mx(14), mx(15));
            out.push(st);
        }
        out
    }

    fn g32(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        st[a] = st[a].wrapping_add(st[b]).wrapping_add(x);
        st[d] = (st[d] ^ st[a]).rotate_right(16);
        st[c] = st[c].wrapping_add(st[d]);
        st[b] = (st[b] ^ st[c]).rotate_right(12);
        st[a] = st[a].wrapping_add(st[b]).wrapping_add(y);
        st[d] = (st[d] ^ st[a]).rotate_right(8);
        st[c] = st[c].wrapping_add(st[d]);
        st[b] = (st[b] ^ st[c]).rotate_right(7);
    }

    #[test]
    fn bisect_state_divergence() {
        let key: u64 = 0x1234_5678_9ABC_DEF0;
        let inputs: [bool; 64] = std::array::from_fn(|k| (key >> k) & 1 == 1);
        let states = scalar_states(key);
        let m = msg_words();
        for round in 0..7 {
            let mut b = Builder::new();
            let mut st = initial_state();
            run_rounds(&mut b, &mut st, &m, round + 1);
            for w in 0..16 {
                let want = states[round + 1][w];
                let mut acc = None;
                for bit in 0..32 {
                    let expect = (want >> bit) & 1 == 1;
                    let d = match acc {
                        None => if expect { st[w][bit] } else { b.not(st[w][bit]) },
                        Some(a) => {
                            let d = if expect { st[w][bit] } else { b.not(st[w][bit]) };
                            b.and(a, d)
                        }
                    };
                    acc = Some(d);
                }
                let c = Circuit { ops: b.ops.clone(), num_ands: b.num_ands, output: acc.unwrap() };
                if !eval_scalar(&c, &inputs) {
                    println!("FIRST DIVERGENCE: round {} word {}", round, w);
                    return;
                }
            }
        }
        println!("all rounds match");
    }
}

#[cfg(test)]
mod add_tests {
    use super::*;

    fn eq_word_circuit(b: &mut Builder, w: &Word, want: u32) -> Circuit {
        let mut acc = None;
        for bit in 0..32 {
            let expect = (want >> bit) & 1 == 1;
            let d = if expect { w[bit] } else { b.not(w[bit]) };
            acc = Some(match acc {
                None => d,
                Some(a) => b.and(a, d),
            });
        }
        Circuit { ops: b.ops.clone(), num_ands: b.num_ands, output: acc.unwrap() }
    }

    #[test]
    fn add_const_const() {
        let a = const_word(0x6A09_E667);
        let c = const_word(0x510E_527F);
        let mut b = Builder::new();
        let s = add_w(&mut b, &a, &c);
        let ckt = eq_word_circuit(&mut b, &s, 0x6A09_E667u32.wrapping_add(0x510E_527F));
        assert!(eval_scalar(&ckt, &[false; 64]));
    }

    #[test]
    fn add_input_const() {
        for key in [0u64, 1, 0xDEAD_BEEF, u64::MAX] {
            let mut a = const_word(0);
            for bit in 0..32 { a[bit] = bit as u32; }
            let c = const_word(0x6F69_7861);
            let mut b = Builder::new();
            let s = add_w(&mut b, &a, &c);
            let inputs: [bool; 64] = std::array::from_fn(|k| (key >> k) & 1 == 1);
            let want = (key as u32).wrapping_add(0x6F69_7861);
            let ckt = eq_word_circuit(&mut b, &s, want);
            assert!(eval_scalar(&ckt, &inputs), "key={key:#x}");
        }
    }

    #[test]
    fn rotr_input() {
        for key in [0u64, 1, 0xDEAD_BEEF, u64::MAX] {
            let mut a = const_word(0);
            for bit in 0..32 { a[bit] = bit as u32; }
            let r = rotr_w(&a, 16);
            let inputs: [bool; 64] = std::array::from_fn(|k| (key >> k) & 1 == 1);
            let want = (key as u32).rotate_right(16);
            let mut b = Builder::new();
            let ckt = eq_word_circuit(&mut b, &r, want);
            assert!(eval_scalar(&ckt, &inputs), "key={key:#x}");
        }
    }
}

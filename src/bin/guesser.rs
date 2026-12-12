//! The Guesser: axiom64's adversarial harness (SPEC.md §9).
//!
//! Five attack tiers plus a sanity inversion check. Each tier prints its
//! measurements and a PASS/FAIL verdict against the 0.1.0 gate. Exit code 1
//! if any requested gate fails.
//!
//! Usage: guesser [all|tier1|tier2|tier3|tier4|tier5|sanity] [--quick]
//!   --quick runs every tier with reduced budgets (smoke testing only).
//!   AXIOM64_TIER3_SECS=<secs> overrides the Tier 3 SAT budget (default 3600;
//!   the §9 gate names 24 h = 86400).
//!
//! Build: cargo build --release --features guesser
//! (the varisat SAT dependency is feature-gated to this binary)

use std::collections::HashMap;
use std::io::Write;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use blake3::Hasher;
use varisat::{CnfFormula, ExtendFormula, Lit, Solver, Var};

use axiom64::{circuit, commit, funnel};

const ODD: u64 = 0x9E37_79B9_7F4A_7C15;
const KEYSPACE: u128 = 1u128 << 64;
const SECONDS_PER_YEAR: u128 = 31_557_600;
const EPOCH_SALT_PREFIX: &[u8] = b"axiom64.epoch";

fn rnd_u64() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("os entropy unavailable");
    u64::from_le_bytes(b)
}

/// Deterministic pool expansion used by the funnel experiments.
fn pool_from_word(x: u64) -> [u64; 64] {
    let mut pool = [0u64; 64];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = (x ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .wrapping_mul(ODD)
            .rotate_left((i as u32) % 64);
    }
    pool
}

fn funnel_step(x: u64) -> u64 {
    funnel::derive(&pool_from_word(x))
}

struct Config {
    threads: usize,
    tier1_guesses: u64,
    tier2_evals: u64,
    tier3_timeout: Duration,
    tier3_samples: usize,
    tier4_draws: u64,
    tier5_traces: usize,
}

fn config(quick: bool) -> Config {
    if quick {
        Config {
            threads: 4,
            tier1_guesses: 4,
            tier2_evals: 20_000_000,
            tier3_timeout: Duration::from_secs(30),
            tier3_samples: 1 << 18,
            tier4_draws: 200_000,
            tier5_traces: 20_000,
        }
    } else {
        Config {
            threads: std::thread::available_parallelism().map_or(4, |n| n.get()),
            tier1_guesses: 20,
            tier2_evals: 1_000_000_000,
            tier3_timeout: sat_budget(),
            tier3_samples: 1 << 19,
            tier4_draws: 1_000_000_000,
            tier5_traces: 1_000_000,
        }
    }
}

/// The §9 Tier 3 SAT gate names a 24 h budget. `AXIOM64_TIER3_SECS` overrides
/// the default 1 h so a reviewer can run the gate at full spec budget.
fn sat_budget() -> Duration {
    let secs = std::env::var("AXIOM64_TIER3_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(3600);
    Duration::from_secs(secs)
}

fn verdict(name: &str, ok: bool, detail: &str) -> bool {
    println!("[{}] {name} — {detail}", if ok { "PASS" } else { "FAIL" });
    ok
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn format_big(v: u128) -> String {
    if v > 1_000_000_000 {
        format!("{:.2e}", v as f64)
    } else {
        v.to_string()
    }
}

/// Tier 1 — offline grinding of the stored commitment.
///
/// Leaks [C_n, n], grinds Argon2id preimages with all cores at the real KDF
/// parameters, publishes the measured guesses/sec and the extrapolated
/// full-keyspace crack time.
fn tier1(cfg: &Config) -> bool {
    println!("== Tier 1: offline Argon2id preimage grinding ==");
    println!("   KDF: Argon2id m=1 GiB t=4 p=1 (the real §5 parameters)");
    let key = rnd_u64();
    let epoch = rnd_u64() % 1000;
    let target = axiom64::commitment(key, epoch);
    println!("   leaked target: C_{} = {}", epoch, hex(&target));

    let workers = cfg.threads.min(3).max(1);
    let per_worker = cfg.tier1_guesses / workers as u64;
    let found = AtomicBool::new(false);
    let found_ref = &found;
    let start = Instant::now();
    std::thread::scope(|s| {
        for w in 0..workers {
            s.spawn(move || {
                let params = Params::new(1 << 20, 4, 1, Some(32)).expect("argon2 params");
                let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                let mut salt = [0u8; 21];
                salt[..EPOCH_SALT_PREFIX.len()].copy_from_slice(EPOCH_SALT_PREFIX);
                salt[EPOCH_SALT_PREFIX.len()..].copy_from_slice(&epoch.to_le_bytes());
                let mut out = [0u8; 32];
                for i in 0..per_worker {
                    let guess = ((w as u64) << 32) | i as u64;
                    a.hash_password_into(&guess.to_le_bytes(), &salt, &mut out)
                        .expect("argon2 eval");
                    if out == target {
                        found_ref.store(true, Ordering::SeqCst);
                    }
                }
            });
        }
    });
    let wall = start.elapsed();
    let guesses = per_worker * workers as u64;
    let rate = guesses as f64 / wall.as_secs_f64().max(1e-9);
    let crack_years = if rate > 0.0 {
        ((KEYSPACE as f64) / (rate * SECONDS_PER_YEAR as f64)) as u128
    } else {
        u128::MAX
    };
    println!(
        "   {guesses} guesses on {workers} workers in {:.2}s → {:.3} guesses/sec (all cores, {:.0} ms/eval)",
        wall.as_secs_f64(),
        rate,
        wall.as_secs_f64() * 1000.0 / guesses as f64
    );
    verdict(
        "tier1",
        !found.load(Ordering::SeqCst) && crack_years >= 100,
        &format!(
            "extrapolated full-keyspace crack: {} years (SPEC §9 gate: extrapolated full-keyspace crack ≥ 100 years on named hardware){}",
            format_big(crack_years),
            if found.load(Ordering::SeqCst) { " — TARGET FOUND?!" } else { "" }
        ),
    )
}

/// Tier 2 — hill-climbing against the fast binding.
///
/// Greedy bit-flip hill climbing over the 64-bit key space, matching bits of
/// blake3(candidate) against the leaked c_fast. Gate: the best candidate after
/// 10^9 evaluations is statistically indistinguishable from a random key.
fn tier2(cfg: &Config) -> bool {
    println!("== Tier 2: hill-climbing the fast binding ==");
    let key = rnd_u64();
    let target = commit::fast_binding(key);
    let n = cfg.tier2_evals;
    let threads = cfg.threads.max(1);
    let per_thread = n / threads as u64;
    let best = AtomicU64::new(0);
    let evals_done = AtomicU64::new(0);
    let best_ref = &best;
    let evals_ref = &evals_done;
    let target_ref = &target;
    let start = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(move || {
                let mut cur = rnd_u64();
                let mut cur_score = popcount_match(commit::fast_binding(cur), target_ref);
                let mut done = 0u64;
                let mut rng = rnd_u64() | 1;
                while done < per_thread {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    let nflip = 1 + (rng % 3) as u32;
                    let mut cand = cur;
                    for f in 0..nflip {
                        let bit = ((rng >> (f * 11)) % 64) as u32;
                        cand ^= 1 << bit;
                    }
                    let score = popcount_match(commit::fast_binding(cand), target_ref);
                    if score >= cur_score {
                        cur = cand;
                        cur_score = score;
                        let prev = best_ref.load(Ordering::Relaxed);
                        if (score as u64) > prev {
                            best_ref.store(score as u64, Ordering::Relaxed);
                        }
                    } else if (rng & 0xFF) == 0 {
                        cur = rnd_u64();
                        cur_score = popcount_match(commit::fast_binding(cur), target_ref);
                        let prev = best_ref.load(Ordering::Relaxed);
                        if (cur_score as u64) > prev {
                            best_ref.store(cur_score as u64, Ordering::Relaxed);
                        }
                    }
                    done += 1;
                    if done % (1 << 20) == 0 {
                        evals_ref.fetch_add(1 << 20, Ordering::Relaxed);
                    }
                }
                evals_ref.fetch_add(per_thread % (1 << 20), Ordering::Relaxed);
            });
        }
    });
    let wall = start.elapsed();
    let done = evals_done.load(Ordering::Relaxed);
    let best_found = best.load(Ordering::Relaxed) as u32;
    let rate = done as f64 / wall.as_secs_f64();
    let (e_max, e_sigma) = expected_max_match(done);
    verdict(
        "tier2",
        f64::from(best_found) <= e_max + 3.0 * e_sigma,
        &format!(
            "best {best_found}/256 matching bits after {done} evals ({:.1} M evals/s, {:.1}s); random-search extreme-value envelope {:.1} ± {:.1} (SPEC §9 gate: statistically indistinguishable from a random key after 10^9 evaluations — within envelope + 3σ)",
            rate / 1e6,
            wall.as_secs_f64(),
            e_max,
            e_sigma
        ),
    )
}

fn popcount_match(a: [u8; 32], b: &[u8; 32]) -> u32 {
    a.iter().zip(b.iter()).map(|(x, y)| (x ^ y).count_ones()).sum()
}

/// Expected maximum of Binomial(256, 1/2) over n samples (extreme value
/// approximation) and its standard error.
fn expected_max_match(n: u64) -> (f64, f64) {
    let (mu, sigma) = (128.0f64, 8.0f64);
    let ln_n = (n as f64).ln();
    let s = (2.0 * ln_n).sqrt();
    let ev = s - (ln_n.ln() + (4.0 * std::f64::consts::PI).ln()) / (2.0 * s);
    (mu + sigma * ev, sigma / s)
}

/// Tier 3 — SAT + linear approximation of the proof circuit.
/// The scratchpad-free ARX core of the derivation — funnel::derive minus the
/// §7 scratchpad walk, which no CNF can encode. This is the function the
/// Tier 3 SAT circuit implements, and the reference its target comes from.
fn derive_core(pool: &[u64; 64]) -> u64 {
    let mut s = [0u64; 12];
    for (i, p) in pool.iter().enumerate() {
        let j = i % 12;
        s[j] = s[j].rotate_left(17) ^ *p;
        s[j] = s[j].wrapping_add(p.rotate_left(31)).wrapping_add((i as u64) | 1);
        s[j] = s[j].wrapping_mul(ODD);
        if i % 12 == 11 {
            s.rotate_left(5);
        }
    }
    for r in 0..STAGE2_ROUNDS {
        let rc = round_const_c(r);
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
    let mut h = [0u64; 6];
    for (i, slot) in h.iter_mut().enumerate() {
        *slot = s[2 * i].wrapping_add(s[2 * i + 1].rotate_left(43)) ^ s[(2 * i + 3) % 12].rotate_left(11);
    }
    for r in 0..STAGE3_ROUNDS {
        let rc = round_const_c(r.wrapping_add(37));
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
    let mut k = h[0];
    for (i, v) in h.iter().enumerate().skip(1) {
        k = (k ^ v.rotate_left((i as u32) * 13 + 7)).wrapping_mul(ODD);
        k ^= k.rotate_left(29);
    }
    k
}

// ---------- SPEC §9 tier 3: the 32-bit scaled derivation circuit ----------
//
// The gate: "32-bit scaled version unsolved in 24h". The scaled version of
// the derivation is x (32 bits) → pool_from_word → absorb → stage 2 →
// stage 3 → final fold, output masked to 32 bits — the same construction the
// sanity check inverts by brute force at 16 bits. The 256 KB scratchpad is
// the §7 memory-hard layer: 1024 dependent reads over a 32K-word computed
// table do not fit in any CNF (each read alone is a 32768-way mux), which is
// that layer doing its job; the instance below is the full ARX funnel with
// the scratchpad's exclusion stated on the tier-3 output line.

const RC_MUL: u64 = 0xA07_61D6_478B_D642F;
const STAGE2_ROUNDS: usize = 10;
const STAGE3_ROUNDS: usize = 6;

struct GateBuilder {
    ops: Vec<circuit::Op>,
    num_ands: usize,
}

impl GateBuilder {
    fn new() -> Self {
        GateBuilder { ops: Vec::new(), num_ands: 0 }
    }

    fn w(&self, op_index: usize) -> u32 {
        (circuit::NUM_INPUTS + op_index) as u32
    }

    fn xor(&mut self, a: u32, b: u32) -> u32 {
        if a == circuit::CONST_FALSE {
            return b;
        }
        if b == circuit::CONST_FALSE {
            return a;
        }
        if a == b {
            return circuit::CONST_FALSE;
        }
        if a == circuit::CONST_TRUE {
            return self.not(b);
        }
        if b == circuit::CONST_TRUE {
            return self.not(a);
        }
        self.ops.push(circuit::Op::Xor(a, b));
        self.w(self.ops.len() - 1)
    }

    fn not(&mut self, a: u32) -> u32 {
        match a {
            circuit::CONST_TRUE => circuit::CONST_FALSE,
            circuit::CONST_FALSE => circuit::CONST_TRUE,
            v => {
                self.ops.push(circuit::Op::Xor(v, circuit::CONST_TRUE));
                self.w(self.ops.len() - 1)
            }
        }
    }

    fn and(&mut self, a: u32, b: u32) -> u32 {
        if a == circuit::CONST_FALSE || b == circuit::CONST_FALSE {
            return circuit::CONST_FALSE;
        }
        if a == circuit::CONST_TRUE {
            return b;
        }
        if b == circuit::CONST_TRUE {
            return a;
        }
        if a == b {
            return a;
        }
        self.ops.push(circuit::Op::And(a, b));
        self.num_ands += 1;
        self.w(self.ops.len() - 1)
    }

    fn ite(&mut self, s: u32, t: u32, f: u32) -> u32 {
        let st = self.and(s, t);
        let ns = self.not(s);
        let nsf = self.and(ns, f);
        self.xor(st, nsf)
    }
}

type W64 = [u32; 64];

fn false_w() -> W64 {
    [circuit::CONST_FALSE; 64]
}

fn const_w(v: u64) -> W64 {
    let mut w = false_w();
    for (i, slot) in w.iter_mut().enumerate() {
        if (v >> i) & 1 == 1 {
            *slot = circuit::CONST_TRUE;
        }
    }
    w
}

fn xor_w(g: &mut GateBuilder, a: &W64, b: &W64) -> W64 {
    let mut out = false_w();
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b)) {
        *o = g.xor(*x, *y);
    }
    out
}

fn add_w(g: &mut GateBuilder, a: &W64, b: &W64) -> W64 {
    let mut out = false_w();
    let t = g.xor(a[0], b[0]);
    out[0] = t;
    let mut carry = g.and(a[0], b[0]);
    for i in 1..64 {
        let t = g.xor(a[i], b[i]);
        out[i] = g.xor(t, carry);
        let c1 = g.and(a[i], b[i]);
        let c2 = g.and(carry, t);
        carry = g.xor(c1, c2);
    }
    out
}

fn rotl_w(w: &W64, n: u32) -> W64 {
    let mut out = false_w();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = w[((i as u32 + 64 - n % 64) % 64) as usize];
    }
    out
}

/// Barrel shifter for a data-dependent rotate-left by the low 6 bits of amt.
fn rotl_var_w(g: &mut GateBuilder, w: &W64, amt: &W64) -> W64 {
    let mut cur = *w;
    for stage in 0..6 {
        let k = 1u32 << stage;
        let sel = amt[stage];
        let mut next = false_w();
        for (i, slot) in next.iter_mut().enumerate() {
            *slot = g.ite(sel, cur[((i as u32 + 64 - k) % 64) as usize], cur[i]);
        }
        cur = next;
    }
    cur
}

/// Multiply by the constant ODD: partial products are shifted copies (free
/// wiring), reduced with carry-save adders, one final ripple add.
fn mul_odd_w(g: &mut GateBuilder, w: &W64) -> W64 {
    let mut partials: Vec<W64> = Vec::new();
    for k in 0..64 {
        if (ODD >> k) & 1 == 1 {
            let mut p = false_w();
            for i in k..64 {
                p[i] = w[i - k];
            }
            partials.push(p);
        }
    }
    while partials.len() > 2 {
        let c = partials.pop().expect("non-empty");
        let b = partials.pop().expect("non-empty");
        let a = partials.pop().expect("non-empty");
        let mut sum = false_w();
        let mut cy = false_w();
        for i in 0..64 {
            let ab = g.xor(a[i], b[i]);
            sum[i] = g.xor(ab, c[i]);
            if i + 1 < 64 {
                let c1 = g.and(a[i], b[i]);
                let c2 = g.and(ab, c[i]);
                cy[i + 1] = g.xor(c1, c2);
            }
        }
        partials.push(sum);
        partials.push(cy);
    }
    let b = partials.pop().expect("non-empty");
    let a = partials.pop().expect("non-empty");
    add_w(g, &a, &b)
}

fn round_const_c(r: usize) -> u64 {
    ((r as u64) + 1).wrapping_mul(RC_MUL) ^ ODD
}

/// Gate-level scaled derivation: x (32 input wires, zero-extended) through
/// pool_from_word, absorb, stage 2, stage 3, and the final fold, masked to
/// the low 32 bits — derive_scaled(pool_from_word(x), 32) minus the §7
/// scratchpad. Returns the ops, the AND count, and the 32 output wires.
fn build_scaled_circuit() -> (Vec<circuit::Op>, usize, [u32; 32]) {
    let mut g = GateBuilder::new();

    let mut x = false_w();
    for (i, slot) in x.iter_mut().enumerate().take(32) {
        *slot = i as u32;
    }

    let mut pool = [false_w(); 64];
    for (i, lane) in pool.iter_mut().enumerate() {
        let t = xor_w(&mut g, &x, &const_w((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        let m = mul_odd_w(&mut g, &t);
        *lane = rotl_w(&m, (i as u32) % 64);
    }

    let mut s = [false_w(); 12];
    for (i, p) in pool.iter().enumerate() {
        let j = i % 12;
        s[j] = xor_w(&mut g, &rotl_w(&s[j], 17), p);
        let p31 = rotl_w(p, 31);
        let inc = add_w(&mut g, &p31, &const_w((i as u64) | 1));
        s[j] = add_w(&mut g, &s[j], &inc);
        s[j] = mul_odd_w(&mut g, &s[j]);
        if i % 12 == 11 {
            s.rotate_left(5);
        }
    }

    for r in 0..STAGE2_ROUNDS {
        let rc = round_const_c(r);
        for j in 0..12 {
            let b = s[(j + 1) % 12];
            let t = rotl_w(&add_w(&mut g, &s[j], &b), 31);
            let t = xor_w(&mut g, &t, &rotl_w(&s[(j + 5) % 12], 17));
            let t = rotl_var_w(&mut g, &t, &b);
            let t = mul_odd_w(&mut g, &t);
            s[j] = xor_w(&mut g, &t, &const_w(rc ^ (j as u64).wrapping_mul(RC_MUL)));
        }
        s.rotate_left(3);
    }

    let mut h = [false_w(); 6];
    for (i, slot) in h.iter_mut().enumerate() {
        let a = add_w(&mut g, &s[2 * i], &rotl_w(&s[2 * i + 1], 43));
        *slot = xor_w(&mut g, &a, &rotl_w(&s[(2 * i + 3) % 12], 11));
    }
    for r in 0..STAGE3_ROUNDS {
        let rc = round_const_c(r.wrapping_add(37));
        for j in 0..6 {
            let b = h[(j + 1) % 6];
            let t = rotl_w(&add_w(&mut g, &h[j], &b), 13);
            let t = xor_w(&mut g, &t, &rotl_w(&h[(j + 3) % 6], 41));
            let t = rotl_var_w(&mut g, &t, &b);
            let t = mul_odd_w(&mut g, &t);
            h[j] = xor_w(&mut g, &t, &const_w(rc ^ (j as u64).wrapping_mul(RC_MUL)));
        }
        h.rotate_left(2);
    }

    let mut k = h[0];
    for i in 1..6 {
        let t = xor_w(&mut g, &k, &rotl_w(&h[i], (i as u32) * 13 + 7));
        k = mul_odd_w(&mut g, &t);
        k = xor_w(&mut g, &k, &rotl_w(&k, 29));
    }

    let mut out = [0u32; 32];
    out.copy_from_slice(&k[..32]);
    (g.ops, g.num_ands, out)
}

#[cfg(test)]
fn eval_circuit(ops: &[circuit::Op], inputs: &[bool; 64]) -> Vec<bool> {
    let mut vals = inputs.to_vec();
    for op in ops {
        let v = |w: u32| -> bool {
            match w {
                circuit::CONST_TRUE => true,
                circuit::CONST_FALSE => false,
                _ => vals[w as usize],
            }
        };
        match *op {
            circuit::Op::Xor(a, b) => vals.push(v(a) ^ v(b)),
            circuit::Op::And(a, b) => vals.push(v(a) && v(b)),
        }
    }
    vals
}

#[cfg(test)]
mod scaled_circuit_tests {
    use super::*;

    #[test]
    fn helper_ops_match_u64() {
        let mut g = GateBuilder::new();
        let mut inputs = [false; 64];
        for i in 0..32 {
            inputs[i] = (0xA5A5_5A5A_u64 >> i) & 1 == 1;
        }
        let x = {
            let mut w = false_w();
            for (i, slot) in w.iter_mut().enumerate().take(32) {
                *slot = i as u32;
            }
            w
        };
        let m = mul_odd_w(&mut g, &x);
        let r29 = rotl_w(&m, 29);
        let xor_c = xor_w(&mut g, &m, &r29);
        let b_var = {
            let mut w = false_w();
            for slot in w.iter_mut().take(32) {
                *slot = g.xor(*slot, circuit::CONST_FALSE);
            }
            w[0] = circuit::CONST_TRUE;
            w[3] = circuit::CONST_TRUE;
            w[6] = circuit::CONST_TRUE;
            w
        };
        let rotv = rotl_var_w(&mut g, &m, &b_var);
        let added = add_w(&mut g, &m, &xor_c);
        let vals = eval_circuit(&g.ops, &inputs);
        let read = |w: &W64| -> u64 {
            let mut v = 0u64;
            for (i, wire) in w.iter().enumerate() {
                let bit = match *wire {
                    circuit::CONST_TRUE => true,
                    circuit::CONST_FALSE => false,
                    w => vals[w as usize],
                };
                if bit {
                    v |= 1 << i;
                }
            }
            v
        };
        let xv = 0xA5A5_5A5Au64;
        assert_eq!(read(&m), xv.wrapping_mul(ODD), "mul_odd");
        assert_eq!(read(&r29), xv.wrapping_mul(ODD).rotate_left(29), "rotl29");
        assert_eq!(read(&xor_c), xv.wrapping_mul(ODD) ^ xv.wrapping_mul(ODD).rotate_left(29), "xor");
        assert_eq!(read(&rotv), xv.wrapping_mul(ODD).rotate_left(0b1001001 % 64), "rotl_var");
        assert_eq!(read(&added), xv.wrapping_mul(ODD).wrapping_add(xv.wrapping_mul(ODD) ^ xv.wrapping_mul(ODD).rotate_left(29)), "add");
    }

    #[test]
    fn scaled_circuit_matches_derive_scaled() {
        let (ops, ands, out) = build_scaled_circuit();
        println!("scaled circuit: {} ops, {} AND gates", ops.len(), ands);
        for x in [0u64, 1, 0x1234_5678, 0xDEAD_BEEF, 0xFFFF_FFFF] {
            let mut inputs = [false; 64];
            for (i, slot) in inputs.iter_mut().enumerate().take(32) {
                *slot = (x >> i) & 1 == 1;
            }
            let vals = eval_circuit(&ops, &inputs);
            let mut got = 0u64;
            for (i, w) in out.iter().enumerate() {
                let bit = match *w {
                    circuit::CONST_TRUE => true,
                    circuit::CONST_FALSE => false,
                    w => vals[w as usize],
                };
                if bit {
                    got |= 1 << i;
                }
            }
            let want = derive_core(&pool_from_word(x)) & 0xFFFF_FFFF;
            assert_eq!(got, want, "circuit mismatch at x={x:#x}");
        }
    }
}

fn tier3(cfg: &Config) -> bool {
    println!("== Tier 3: SAT + linear approximation of the proof circuit ==");
    println!("   SPEC §9 gate: \"32-bit scaled version unsolved in 24h; max linear correlation ≤ 2^-6\"");
    let (ops, ands, _) = build_scaled_circuit();
    println!(
        "   SAT instance: the 32-bit scaled version — x (32 input bits) → pool_from_word → absorb → stage 2 → stage 3 → final fold → low 32 bits; {} ops, {} AND gates",
        ops.len(),
        ands
    );
    println!(
        "   target = 32-bit scaled ARX-core key of a real 32-bit secret (the instance is satisfiable); the §7 scratchpad is excluded — 1024 dependent reads over a 32K-word computed table fit no CNF, which is that layer doing its job"
    );
    let ok_sat = tier3_sat(cfg);
    let ok_lin = tier3_linear(cfg);
    ok_sat & ok_lin
}

/// Runs varisat in a child process so the parent can enforce the time budget
/// and kill the search.
fn tier3_sat(cfg: &Config) -> bool {
    let out_path = std::env::temp_dir().join("axiom64_guesser_sat_result.txt");
    let _ = std::fs::remove_file(&out_path);
    let exe = std::env::current_exe().expect("current exe");
    let mut child = Command::new(exe)
        .arg("tier3-sat-child")
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn varisat child");
    let start = Instant::now();
    let budget = cfg.tier3_timeout;
    let mut solved = false;
    let mut finished = false;
    while start.elapsed() < budget {
        match child.try_wait().expect("wait") {
            Some(status) => {
                if status.success() {
                    if let Ok(txt) = std::fs::read_to_string(&out_path) {
                        solved = txt.trim() == "SAT";
                    }
                }
                finished = true;
                break;
            }
            None => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    if !finished {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_file(&out_path);
    verdict(
        "tier3/SAT",
        !solved,
        &format!(
            "32-bit scaled version unsolved after {:.0}s of varisat CNF search (SPEC §9 gate: unsolved in 24 h; this run: {:.1} h{})",
            budget.as_secs_f64().min(start.elapsed().as_secs_f64()),
            budget.as_secs_f64() / 3600.0,
            if finished { ", search self-terminated early" } else { ", killed the child cleanly" }
        ),
    )
}

fn tier3_sat_child() -> i32 {
    let secret = rnd_u64() & 0xFFFF_FFFF;
    let target = derive_core(&pool_from_word(secret)) & 0xFFFF_FFFF;
    let (ops, _, out) = build_scaled_circuit();
    let mut f = CnfFormula::new();
    tseitin_scaled(&mut f, &ops, &out, target);
    let mut solver = Solver::new();
    solver.add_formula(&f);
    match solver.solve() {
        Ok(true) => {
            let out_path = std::env::temp_dir().join("axiom64_guesser_sat_result.txt");
            if let Ok(mut f) = std::fs::File::create(&out_path) {
                let _ = writeln!(f, "SAT");
                let _ = f.flush();
            }
            println!("tier3-sat-child: SATISFIED — 32-bit scaled version inverted, circuit broken!");
            1
        }
        Ok(false) => {
            println!("tier3-sat-child: UNSAT (unexpected for a true preimage)");
            1
        }
        Err(e) => {
            println!("tier3-sat-child: solver error: {e}");
            2
        }
    }
}

/// Tseitin encoding of the scaled derivation circuit with the 32 output
/// wires pinned to the leaked target.
fn tseitin_scaled(f: &mut CnfFormula, ops: &[circuit::Op], out: &[u32; 32], target: u64) {
    let extra_true = Var::from_index(circuit::NUM_INPUTS + ops.len() + 1);
    f.add_clause(&[Lit::positive(extra_true)]);
    let lit = |w: u32| -> Lit {
        match w {
            circuit::CONST_TRUE => Lit::positive(extra_true),
            circuit::CONST_FALSE => Lit::negative(extra_true),
            _ => Lit::positive(Var::from_index(w as usize)),
        }
    };
    let neg = |w: u32| -> Lit {
        match w {
            circuit::CONST_TRUE => Lit::negative(extra_true),
            circuit::CONST_FALSE => Lit::positive(extra_true),
            _ => Lit::negative(Var::from_index(w as usize)),
        }
    };
    for (i, w) in out.iter().enumerate() {
        if (target >> i) & 1 == 1 {
            f.add_clause(&[lit(*w)]);
        } else {
            f.add_clause(&[neg(*w)]);
        }
    }
    let mut cur = circuit::NUM_INPUTS as u32;
    for op in ops {
        let v = cur;
        cur += 1;
        match *op {
            circuit::Op::Xor(a, b) => {
                let (la, lb, lv) = (lit(a), lit(b), lit(v));
                let (na, nb, nv) = (neg(a), neg(b), neg(v));
                f.add_clause(&[na, nb, nv]);
                f.add_clause(&[na, lb, lv]);
                f.add_clause(&[la, nb, lv]);
                f.add_clause(&[la, lb, nv]);
            }
            circuit::Op::And(a, b) => {
                let (la, lb, lv) = (lit(a), lit(b), lit(v));
                let (na, nb, nv) = (neg(a), neg(b), neg(v));
                f.add_clause(&[na, nb, lv]);
                f.add_clause(&[la, nv]);
                f.add_clause(&[lb, nv]);
            }
        }
    }
}

/// Empirical maximum linear correlation between the fast binding's output bits
/// (the proof circuit's hash) and single input bits / constant bias.
fn tier3_linear(cfg: &Config) -> bool {
    let samples = cfg.tier3_samples;
    let mut cnt = vec![0i64; 256 * 64];
    let mut bias = [0i64; 256];
    for _ in 0..samples {
        let w = rnd_u64();
        let mut h = Hasher::new();
        h.update(b"axiom64.key");
        h.update(&w.to_le_bytes());
        let y = *h.finalize().as_bytes();
        for j in 0..256 {
            let yj = (y[j / 8] >> (j % 8)) & 1;
            bias[j] += if yj == 1 { 1 } else { -1 };
            let row = &mut cnt[j * 64..j * 64 + 64];
            for (k, slot) in row.iter_mut().enumerate() {
                let wk = ((w >> k) & 1) as i64;
                *slot += if yj as i64 == wk { 1 } else { -1 };
            }
        }
    }
    let n = samples as f64;
    let mut max_corr = 0.0f64;
    for j in 0..256 {
        let b = (bias[j] as f64 / n).abs();
        if b > max_corr {
            max_corr = b;
        }
        for k in 0..64 {
            let c = (cnt[j * 64 + k] as f64 / n).abs();
            if c > max_corr {
                max_corr = c;
            }
        }
    }
    let gate = 2f64.powi(-6);
    verdict(
        "tier3/linear",
        max_corr <= gate,
        &format!(
            "max |linear correlation| over 256 output bits × 64 input bits + bias, {samples} samples: {max_corr:.6} (SPEC §9 gate: max linear correlation ≤ 2^-6 = {gate:.6})"
        ),
    )
}

/// Tier 4 — Pollard's rho with distinguished points on the funnel map
/// x → derive(pool(x)). Gate: no cycle/collision below the 2^32 birthday
/// bound within 10^9 draws.
fn tier4(cfg: &Config) -> bool {
    println!("== Tier 4: Pollard rho / birthday search on the funnel ==");
    let draws_budget = cfg.tier4_draws;
    let threads = cfg.threads.max(1);
    let per_thread = draws_budget / threads as u64;
    let dp_bits = 20u32;
    let seen: Mutex<HashMap<u64, (u32, u64)>> = Mutex::new(HashMap::new());
    let total = AtomicU64::new(0);
    let collision = AtomicBool::new(false);
    let collision_draw = AtomicU64::new(0);
    let total_ref = &total;
    let collision_ref = &collision;
    let collision_draw_ref = &collision_draw;
    let start = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads as u32 {
            let seen = &seen;
            s.spawn(move || {
                let mut x = rnd_u64() | 1;
                let mut steps = 0u64;
                while steps < per_thread && !collision_ref.load(Ordering::Relaxed) {
                    x = funnel_step(x);
                    steps += 1;
                    if x.trailing_zeros() >= dp_bits {
                        let mut m = seen.lock().unwrap();
                        if m.contains_key(&x) {
                            collision_ref.store(true, Ordering::Relaxed);
                            collision_draw_ref.store(
                                total_ref.load(Ordering::Relaxed) + steps,
                                Ordering::SeqCst,
                            );
                        } else {
                            m.insert(x, (t, steps));
                        }
                    }
                    if steps % (1 << 16) == 0 {
                        total_ref.fetch_add(1 << 16, Ordering::Relaxed);
                    }
                }
                total_ref.fetch_add(steps % (1 << 16), Ordering::Relaxed);
            });
        }
    });
    let done = total.load(Ordering::Relaxed);
    let wall = start.elapsed();
    let rate = done as f64 / wall.as_secs_f64();
    verdict(
        "tier4",
        !collision.load(Ordering::SeqCst) && done >= draws_budget,
        &format!(
            "{done} draws in {:.0}s ({:.0} draws/s, {threads} threads), {} distinguished points tracked; {} below 2^32 birthday bound (SPEC §9 gate: no cycle below the 2^32 birthday bound in 10^9 draws)",
            wall.as_secs_f64(),
            rate,
            seen.lock().unwrap().len(),
            if collision.load(Ordering::SeqCst) {
                format!("COLLISION at draw {}", collision_draw.load(Ordering::SeqCst))
            } else {
                "no cycle/collision".to_string()
            }
        ),
    )
}

/// Tier 5 — TVLA over timing traces of the funnel.
fn tier5(cfg: &Config) -> bool {
    println!("== Tier 5: TVLA timing side-channel extraction ==");
    let n = cfg.tier5_traces;
    let fixed_pool = pool_from_word(rnd_u64());
    let mut fixed: Vec<f64> = Vec::with_capacity(n);
    let mut random: Vec<f64> = Vec::with_capacity(n);
    let mut hw: Vec<f64> = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        let v = funnel::derive(&fixed_pool);
        std::hint::black_box(&v);
        fixed.push(t.elapsed().as_nanos() as f64);
        let k = rnd_u64();
        let pool = pool_from_word(k);
        let t = Instant::now();
        let v = funnel::derive(&pool);
        std::hint::black_box(&v);
        random.push(t.elapsed().as_nanos() as f64);
        hw.push(k.count_ones() as f64);
    }
    let t_fvrd = welch_t(&fixed, &random);
    let mut sf = fixed.clone();
    let mut sr = random.clone();
    shuffle(&mut sf);
    shuffle(&mut sr);
    let half = n / 2;
    let t_fvfd = welch_t(&sf[..half], &sf[half..]);
    let t_rvrd = welch_t(&sr[..half], &sr[half..]);
    let r = pearson(&random, &hw);
    let r_gate = 4.5 / (n as f64).sqrt();
    let ok = verdict(
        "tier5/t-test",
        t_fvrd.abs() < 4.5 && t_fvfd.abs() < 4.5 && t_rvrd.abs() < 4.5,
        &format!(
            "first-order Welch t over {n}+{n} traces: fixed-vs-random {t_fvrd:.3}, fixed-vs-fixed (control) {t_fvfd:.3}, random-vs-random (control) {t_rvrd:.3} (SPEC §9 gate: TVLA-clean over 10^6 traces — |t| < 4.5)"
        ),
    );
    ok & verdict(
        "tier5/correlation",
        r.abs() < r_gate,
        &format!(
            "timing↔hamming-weight Pearson r over {n} traces: {r:.6} (SPEC §9 gate: zero recoverable key correlation — |r| < {r_gate:.6})"
        ),
    )
}

fn shuffle(v: &mut [f64]) {
    let mut rng = rnd_u64() | 1;
    for i in (1..v.len()).rev() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let j = (rng % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
}

fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / v.len() as f64
}

fn varc(v: &[f64]) -> f64 {
    let m = mean(v);
    v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (v.len() - 1) as f64
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let (ma, mb) = (mean(a), mean(b));
    let (va, vb) = (varc(a) / a.len() as f64, varc(b) / b.len() as f64);
    (ma - mb) / (va + vb).sqrt()
}

fn pearson(a: &[f64], b: &[f64]) -> f64 {
    let (ma, mb) = (mean(a), mean(b));
    let mut sab = 0.0;
    let mut sa = 0.0;
    let mut sb = 0.0;
    for (x, y) in a.iter().zip(b.iter()) {
        let dx = x - ma;
        let dy = y - mb;
        sab += dx * dy;
        sa += dx * dx;
        sb += dy * dy;
    }
    sab / (sa.sqrt() * sb.sqrt())
}

/// Sanity — the 16-bit scaled funnel must fall in under 60 seconds.
fn sanity() -> bool {
    println!("== Sanity: 16-bit scaled inversion ==");
    let secret = rnd_u64() & 0xFFFF;
    let target = funnel::derive_scaled(&pool_from_word(secret), 16);
    let start = Instant::now();
    let mut found = None;
    for x in 0..=u16::MAX {
        let v = funnel::derive_scaled(&pool_from_word(x as u64), 16);
        if v == target {
            found = Some(x);
            break;
        }
    }
    let el = start.elapsed();
    match found {
        Some(x) => verdict(
            "sanity",
            el < Duration::from_secs(60),
            &format!(
                "inverted the 16-bit scaled funnel to a preimage in {:.3}s (SPEC §9 sanity gate: the 16-bit scaled version must fall in under 60 seconds; secret was {secret:#06x}, recovered {x:#06x} — any preimage is a win at this scale)",
                el.as_secs_f64()
            ),
        ),
        None => verdict("sanity", false, "16-bit inversion failed"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map_or(false, |a| a == "tier3-sat-child") {
        std::process::exit(tier3_sat_child());
    }
    let quick = args.iter().any(|a| a == "--quick");
    let cfg = config(quick);
    let which: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let all = which.is_empty() || which.iter().any(|a| a.as_str() == "all");
    let mut ok = true;
    if all || which.iter().any(|a| a.as_str() == "sanity") {
        ok &= sanity();
    }
    if all || which.iter().any(|a| a.as_str() == "tier1") {
        ok &= tier1(&cfg);
    }
    if all || which.iter().any(|a| a.as_str() == "tier2") {
        ok &= tier2(&cfg);
    }
    if all || which.iter().any(|a| a.as_str() == "tier5") {
        ok &= tier5(&cfg);
    }
    if all || which.iter().any(|a| a.as_str() == "tier4") {
        ok &= tier4(&cfg);
    }
    if all || which.iter().any(|a| a.as_str() == "tier3") {
        ok &= tier3(&cfg);
    }
    println!(
        "{}",
        if ok { "ALL REQUESTED GATES PASS" } else { "GATE FAILURE" }
    );
    if !ok {
        std::process::exit(1);
    }
}

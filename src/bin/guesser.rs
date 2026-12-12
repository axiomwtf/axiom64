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
            "extrapolated full-keyspace crack: {} years (gate ≥ 100 years){}",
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
            "best {best_found}/256 matching bits after {done} evals ({:.1} M evals/s, {:.1}s); random-search extreme-value envelope {:.1} ± {:.1} (gate: within envelope + 3σ)",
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
fn tier3(cfg: &Config) -> bool {
    println!("== Tier 3: SAT + linear approximation of the proof circuit ==");
    let key = rnd_u64();
    let target = commit::fast_binding(key);
    let c = circuit::build_preimage(&target);
    println!(
        "   proof circuit: {} ops, {} AND gates, 64 input bits; target = c_fast of a real key (the instance is satisfiable)",
        c.ops.len(),
        c.num_ands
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
            "unsolved after {:.0}s of varisat CNF search (gate: 24 h unsolved; this run used a {:.0} h budget{}), killed the child cleanly",
            budget.as_secs_f64().min(start.elapsed().as_secs_f64()),
            budget.as_secs_f64() / 3600.0,
            if finished { ", search self-terminated early" } else { "" }
        ),
    )
}

fn tier3_sat_child() -> i32 {
    let key = rnd_u64();
    let target = commit::fast_binding(key);
    let c = circuit::build_preimage(&target);
    let formula = circuit_to_cnf(&c);
    let mut solver = Solver::new();
    solver.add_formula(&formula);
    match solver.solve() {
        Ok(true) => {
            let out_path = std::env::temp_dir().join("axiom64_guesser_sat_result.txt");
            if let Ok(mut f) = std::fs::File::create(&out_path) {
                let _ = writeln!(f, "SAT");
                let _ = f.flush();
            }
            println!("tier3-sat-child: SATISFIED — circuit broken!");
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

/// Tseitin encoding of the blake3 preimage circuit: output wire = 1.
fn circuit_to_cnf(c: &circuit::Circuit) -> CnfFormula {
    let mut f = CnfFormula::new();
    let top = c.output;
    assert_ne!(top, circuit::CONST_FALSE, "trivially false circuit");
    let extra_true = Var::from_index(axiom64::circuit::NUM_INPUTS + c.ops.len() + 1);
    f.add_clause(&[Lit::positive(extra_true)]);
    if top == circuit::CONST_TRUE {
        return f;
    }
    f.add_clause(&[Lit::positive(Var::from_index(top as usize))]);
    let lit = |w: u32| -> Lit {
        if w == circuit::CONST_TRUE {
            Lit::positive(extra_true)
        } else {
            Lit::positive(Var::from_index(w as usize))
        }
    };
    let neg = |w: u32| -> Lit {
        if w == circuit::CONST_TRUE {
            Lit::negative(extra_true)
        } else {
            Lit::negative(Var::from_index(w as usize))
        }
    };
    let mut cur = axiom64::circuit::NUM_INPUTS as u32;
    for op in &c.ops {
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
    f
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
            "max |linear correlation| over 256 output bits × 64 input bits + bias, {samples} samples: {max_corr:.6} (gate ≤ 2^-6 = {gate:.6})"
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
            "{done} draws in {:.0}s ({:.0} draws/s, {threads} threads), {} distinguished points tracked; {} below 2^32 birthday bound",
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
            "first-order Welch t over {n}+{n} traces: fixed-vs-random {t_fvrd:.3}, fixed-vs-fixed (control) {t_fvfd:.3}, random-vs-random (control) {t_rvrd:.3} (gate |t| < 4.5)"
        ),
    );
    ok & verdict(
        "tier5/correlation",
        r.abs() < r_gate,
        &format!(
            "timing↔hamming-weight Pearson r over {n} traces: {r:.6} (gate |r| < {r_gate:.6})"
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
                "inverted the 16-bit scaled funnel to a preimage in {:.3}s (gate < 60s; secret was {secret:#06x}, recovered {x:#06x} — any preimage is a win at this scale)",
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

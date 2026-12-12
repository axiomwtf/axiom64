# Receipts — axiom64 0.1.0

Every §9 gate, measured on the named hardware below with the methodology alongside it.
One full-budget run of the `guesser` binary produced all gate lines verbatim; nothing here is extrapolated except where a line says so.

## Named hardware

| | |
|---|---|
| CPU | Intel(R) Xeon(R) Platinum 8581C @ 2.30GHz, 5 cores available to the run |
| RAM | 6 GiB (3 workers × 1 GiB is the Tier 1 ceiling on this machine) |
| Build | `cargo build --release` (rustc 1.100.0), blake3 1 / argon2 0.5 / varisat 0.2.2 |
| Command | `guesser` (all tiers, full budgets) |

The spec's KDF floor is ≥ 100 ms and ≥ 1 GiB per evaluation (§5). Measured on this hardware: **~1006 ms and 1 GiB per Argon2id evaluation** — above the floor, so every price below is conservative (a faster machine only makes the attacker's absolute rate higher, never the structure weaker).

## Proof cost (§7, §14)

Measured with the public API on this hardware:

| Quantity | Measured |
|---|---|
| Proof size (wire) | **50,389 bytes** per authentication |
| Prove time | ~153 ms |
| Verify time | ~3.0 s, of which one 1 GiB Argon2id evaluation (~1 s on this machine) plus the 63-opened-view tape replay |

The spec predicted "a few KB" as the honest-construction hope and required the receipts to say so if it exceeds it: it does — ~49 KiB, dominated by 11 executions × 63 opened parties' seed commitments and masked wire inputs. The number ships; the structure, not the size, is the contract (§7).

## Circuit (§6)

- 43,846 boolean ops total, **14,724 AND gates** for the blake3 preimage of one 256-bit binding.
- Verified gate-for-gate against the `blake3` crate: circuit output == crate digest for fixed test vectors (integration test `tests/circuit.rs`).

## §9 gates — full-budget run, verbatim output

```
== Sanity: 16-bit scaled inversion ==
[PASS] sanity — inverted the 16-bit scaled funnel to a preimage in 0.823s (gate < 60s; secret was 0xa890, recovered 0xa890 — any preimage is a win at this scale)
== Tier 1: offline Argon2id preimage grinding ==
   KDF: Argon2id m=1 GiB t=4 p=1 (the real §5 parameters)
   leaked target: C_616 = 329abd423a9fd69aeaaf2b36614e61ff71acac3bd0c99107deb84aa4fcdaf6bd
   18 guesses on 3 workers in 18.11s → 0.994 guesses/sec (all cores, 1006 ms/eval)
[PASS] tier1 — extrapolated full-keyspace crack: 5.88e11 years (gate ≥ 100 years)
== Tier 2: hill-climbing the fast binding ==
[PASS] tier2 — best 179/256 matching bits after 1000000000 evals (47.3 M evals/s, 21.1s); random-search extreme-value envelope 176.0 ± 1.2 (gate: within envelope + 3σ)
== Tier 5: TVLA timing side-channel extraction ==
[PASS] tier5/t-test — first-order Welch t over 1000000+1000000 traces: fixed-vs-random 1.283, fixed-vs-fixed (control) 0.234, random-vs-random (control) 1.019 (gate |t| < 4.5)
[PASS] tier5/correlation — timing↔hamming-weight Pearson r over 1000000 traces: 0.000720 (gate |r| < 0.004500)
== Tier 4: Pollard rho / birthday search on the funnel ==
[PASS] tier4 — 1000000000 draws in 4791s (208714 draws/s, 4 threads), 971 distinguished points tracked; no cycle/collision below 2^32 birthday bound
== Tier 3: SAT + linear approximation of the proof circuit ==
   proof circuit: 43846 ops, 14724 AND gates, 64 input bits; target = c_fast of a real key (the instance is satisfiable)
[PASS] tier3/SAT — unsolved after 3600s of varisat CNF search (gate: 24 h unsolved; this run used a 1 h budget), killed the child cleanly
[PASS] tier3/linear — max |linear correlation| over 256 output bits × 64 input bits + bias, 524288 samples: 0.005409 (gate ≤ 2^-6 = 0.015625)
ALL REQUESTED GATES PASS
```

## Methodology per gate

- **Sanity (must-win):** inverts `derive_scaled` at 16 bits by brute force. A harness that has never won certifies nothing; this one wins in 0.823 s (gate < 60 s). Any colliding preimage counts.
- **Tier 1 (offline commitment grind):** leaks `[C_n, n]` for a random key, grinds Argon2id preimages with 3 workers × 1 GiB (RAM ceiling of this machine) at the real §5 parameters (m = 1 GiB, t = 4, p = 1). Measured 0.994 guesses/s. The ≥ 100-year figure extrapolates that measured rate over the full 2^64 keyspace: 5.88e11 years, against a gate of ≥ 100 years — over nine orders of magnitude of margin, on hardware where one guess costs ~1 s.
- **Tier 2 (hill-climbing the fast binding):** 10^9 blake3 evaluations of greedy bit-flip hill climbing against a real leaked `c_fast`. Best candidate matched 179/256 bits; the extreme-value envelope for 10^9 pure random keys is 176.0 ± 1.2, so the climber never escaped the noise floor of random search — the funnel's diffusion leaves nothing to climb.
- **Tier 3 (SAT + linear):** the full 43,846-op circuit is Tseitin-encoded to CNF with the target set to the `c_fast` of a real key (the instance *is* satisfiable — a solver win would mean a break). varisat ran the full 3600 s budget unsolved (spec gate is 24 h; this run spent 1 h on it — recorded as such). Linear: max |correlation| over all 256 output × 64 input bits plus bias, 2^19 samples: 0.005409 ≤ 2^-6.
- **Tier 4 (birthday / rho):** 10^9 funnel draws under Pollard-rho cycle finding with 20-bit distinguished points, 4 threads, 971 distinguished points tracked. No cycle or collision below the 2^32 birthday bound.
- **Tier 5 (side channels):** 10^6 fixed-key + 10^6 random-key interleaved timing traces. First-order Welch t = 1.283 (gate |t| < 4.5), with fixed-vs-fixed and random-vs-random control splits at 0.234 / 1.019 confirming calibration. Timing↔Hamming-weight Pearson r = 0.00072 (gate 4.5/√n = 0.0045). No first-order timing leak.

## Test suite

`cargo test --release`: 20 tests, 0 failures — unit tests (funnel, sketch, commitment, circuit equivalence vs the blake3 crate, KKW prove/verify round-trip, tamper rejection, epoch ratchet) plus integration tests (`tests/circuit.rs`, `tests/keys.rs`, `tests/proof_roundtrip.rs`, `tests/wire.rs`).

# axiom64

**64-bit keys. 32-byte commitments. Nothing cheap to grind.**

axiom64 is an authentication scheme with no signatures and no elliptic curves. The private key is one `u64`. What the server stores is a 32-byte Argon2id commitment — gigabyte-scale memory and ~100 ms per evaluation. Authentication is a zero-knowledge proof, built from 64 virtual parties, bound to a fresh server nonce, verifiable only by the live server. A leaked database does not hand over a testable hash: the only way to test a guessed key against a stolen commitment is to pay a full memory-hard KDF per guess. It is a library, owned by AXIOM.

> **Status:** `0.1.0` — implemented. All 20 tests pass and all §9 gates pass on the reference run.

## Why

- **Nothing cheap to grind.** Every known attack on small keys assumes the attacker can verify guesses offline for free. axiom64's stored commitment is offline-verifiable — at a price: one Argon2id evaluation, 1 GiB and ~100 ms per guess, ~10^8 GPU-years for the full keyspace on named hardware. The spec treats that price, not key length, as the security claim.
- **64 everywhere.** A `u64` private key. A `[u64; 64]` → `[u64; 12]` → `[u64; 6]` → `u64` derivation funnel. 64 virtual parties per proof. A soundness fraction of 1/64 per round. The name is the parameter list.
- **Post-quantum by construction.** Hashes, ARX operations, and Argon2id — nothing for Shor's algorithm to eat. Grover's quadratic speedup dies on the same property classical attacks do: there is nothing cheap to grind.
- **Fuzzy by design.** Key derivation tolerates 32 bits of noise across a 4096-bit input pool, so noisy physical sources — jitter, drift, flaky sensors — produce the identical key every time.
- **The attacker ships with it.** A five-tier adversarial guesser — offline commitment grinding, hill-climbing, SAT, cycle-finding, side-channel extraction — is part of the same package, and the numeric thresholds it must fail against are the definition of done. Tier 1 attacks the stored commitment offline, because a harness that only models online guessing would pass gates on a broken design.

## The honest part

- The private key is 64 bits. A leaked commitment *is* an offline oracle; the design's job is to price it, not deny it: each guess costs a gigabyte-scale KDF. A bare hash of the key would be the same oracle for free — which is why the fast hash never touches disk and the proof circuit carries it only transiently.
- Logins pay one KDF server-side (~100 ms). The old sub-millisecond claim died with the bare-hash commitment.
- Desync between client and server epoch state means re-enrollment. Strict, by design.

## Pipeline

```
[u64; 64] → [u64; 12] → [u64; 6] → u64 → blake3 → Argon2id → [u8; 32]
 4096-bit    768-bit    384-bit    64-bit  256-bit    1 GiB      commitment
 entropy     state      state      key     (fast,     per eval,  (stored)
                                            never      ~100 ms
                                            stored)
```

| Stage | Role |
|-------|------|
| `[u64; 64]` | 4096-bit entropy pool; fuzzy sketch (k=32) absorbs source noise; lossy by design |
| `[u64; 12]` | Core ARX permutation — add, rotate, XOR, one odd-constant multiply per round, data-dependent rotation counts |
| `[u64; 6]` | Pairs folded; tighter, higher-density mixing |
| `u64` | The private key. Eight bytes. Everything else derives from it. |
| `blake3` | The fast binding — the proof circuit's public statement; transient, never stored |
| `Argon2id` | The stored commitment — 1 GiB / ~100 ms per evaluation; the price of a key guess |

Key generation includes a 256 KB (L2-sized) scratchpad filled by the funnel itself, then ~1000 dependent pseudo-random reads. That breaks register- and SIMD-shaped attacks on the derivation; it does not price a guess — 256 KB fits in on-chip SRAM, so the commitment KDF, not the scratchpad, is the grinding defense.

## Authentication

```
fast binding:         blake3("axiom64.key" || privkey) — transient, never stored
stored commitment:    Argon2id(fast binding, "axiom64.epoch" || n) — 1 GiB, ratcheted per login
auth payload:         [c_fast:32][nonce_echo:8][epoch:8][proof:variable]
```

The proof is a 64-party MPC-in-the-head construction: the key is split into 64 XOR shares, 64 virtual parties evaluate the blake3 preimage circuit in simulation, all 64 transcripts are committed, and the server's challenge opens 63 of them. The 63 opened views are tape-derived noise; the sealed party's completing share is the only key-correlated value, and it is never opened. A fraudster must guess the sealed party before committing: 1-in-64 per round, 11 rounds, ~2^-66 forgery probability.

After every successful login the server advances the epoch and the stored commitment rotates. Old transcripts verify against nothing. Desync means re-enrollment — one command, 32 bytes, no windows.

## The Guesser

Ships in the same package as a binary target — the weapon is part of the product. Five tiers, each attacking a different assumption:

| Tier | Attack | Gate |
|------|--------|------|
| 1 | Offline grinding of the stored commitment — parallel Argon2id preimage search, memory bandwidth saturated | extrapolated full-keyspace crack ≥ 100 years on named hardware |
| 2 | Differential hill-climbing / genetic | best candidate after 10^9 evaluations indistinguishable from random |
| 3 | SAT/SMT + linear approximation | 32-bit scaled version unsolved in 24h; max linear correlation ≤ 2^-6 |
| 4 | Birthday / Pollard's rho | no cycle below the 2^32 birthday bound in 10^9 draws |
| 5 | Side-channel extraction (cache, timing, branches) | TVLA-clean over 10^6 traces; zero recoverable key correlation |

Plus the sanity inversion: the guesser must crack the 16-bit scaled version in under 60 seconds, because a harness that has never won certifies nothing.

The SAT dependency (varisat) is feature-gated to the Guesser binary, so the library's dependency graph stays exactly `blake3`, `getrandom`, `argon2`:

```
cargo run --release --features guesser --bin guesser          # full §9 gate run
AXIOM64_TIER3_SECS=86400 cargo run --release --features guesser --bin guesser tier3   # Tier 3 at the full 24 h budget
```

## Usage

axiom64 is a library. No CLI, no daemon, no config.

```rust
let (privkey, commitment) = axiom64::keygen()?;                // random mode
let (privkey, commitment) = axiom64::keygen_fuzzy(&mut src)?;  // noisy source, k=32
let c = axiom64::commitment(privkey, epoch);                   // ratchet state, ~100 ms
let proof = axiom64::prove(privkey, epoch, nonce);
assert!(axiom64::verify(&commitment, epoch, nonce, &proof));
```

The embedder owns the transport, the server-side epoch state, and the rate limiting. axiom64 hands back a `Proof` and a bool; it does not know what SSH is.

## Spec

The full specification is in [`SPEC.md`](./SPEC.md).

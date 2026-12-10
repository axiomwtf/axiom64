# axiom64

**64-bit keys. 32-byte public keys. Post-quantum by construction. Nothing to grind.**

axiom64 is an authentication scheme with no signatures and no elliptic curves. The private key is one `u64`. The public key is its full BLAKE3 commitment — 32 raw bytes. Authentication is a zero-knowledge proof, built from 64 virtual parties, bound to a fresh server nonce, verifiable only by the live server. There is no offline oracle: a captured transcript is dead weight, because the only way to test a guessed key is to ask. It is a library, owned by AXIOM.

> **Status:** `0.1.0` (specification complete, implementation not started)

## Why

- **Nothing to grind.** Every known attack on small keys assumes the attacker can verify guesses offline. axiom64 is built so no artifact — key, transcript, proof — is ever offline-verifiable. Guessing is an online game against a rate-limiting server, and the spec treats that property, not key length, as the security claim.
- **64 everywhere.** A `u64` private key. A `[u64; 64]` → `[u64; 12]` → `[u64; 6]` → `u64` derivation funnel. 64 virtual parties per proof. A soundness fraction of 1/64 per round. The name is the parameter list.
- **Post-quantum by construction.** Hashes and ARX operations only — nothing for Shor's algorithm to eat. Grover's quadratic speedup dies on the same property classical attacks do: no oracle to parallelize against.
- **Fuzzy by design.** Key derivation tolerates 32 bits of noise across a 4096-bit input pool, so noisy physical sources — jitter, drift, flaky sensors — produce the identical key every time.
- **The attacker ships with it.** A five-tier adversarial guesser — naive parallel search, hill-climbing, SAT, cycle-finding, side-channel extraction — is part of the same package, and the numeric thresholds it must fail against are the definition of done.

## The honest part

- The private key is 64 bits. The security claim rests entirely on the protocol property (no offline verification), not on key length. If an implementation ever produces an offline-verifiable artifact, the keyspace is 2^64 and that is that.
- Proofs are hundreds of bytes to a few KB — the price of hash-based zero-knowledge. They exist only at auth time and are never stored.
- Desync between client and server epoch state means re-enrollment. Strict, by design.

## Pipeline

```
[u64; 64] → [u64; 12] → [u64; 6] → u64
 4096-bit    768-bit    384-bit    64-bit
 entropy     state      state      key
```

| Stage | Role |
|-------|------|
| `[u64; 64]` | 4096-bit entropy pool; fuzzy sketch (k=32) absorbs source noise; lossy by design |
| `[u64; 12]` | Core ARX permutation — add, rotate, XOR, one odd-constant multiply per round, data-dependent rotation counts |
| `[u64; 6]` | Pairs folded; tighter, higher-density mixing |
| `u64` | The private key. Eight bytes. Everything else derives from it. |

Key generation and proof verification are both memory-hard: a 256 KB (L2-sized) scratchpad filled by the funnel itself, then ~1000 dependent pseudo-random reads. Real logins stay sub-millisecond; brute-force guessers pay RAM latency on every guess.

## Authentication

```
public key:   32 bytes — blake3("axiom64.key" || privkey), full output, no truncation
commitment:   blake3("axiom64.epoch" || n || privkey) — epoch n, ratcheted per login
auth payload: [hash:32][nonce_echo:8][proof:variable]
```

The proof is a 64-party MPC-in-the-head construction: the key is split into 64 XOR shares, 64 virtual parties evaluate the circuit in simulation, all 64 transcripts are committed, and the server's challenge opens 63 of them. A fraudster must guess the sealed party before committing: 1-in-64 per round, 11 rounds, ~2^-66 forgery probability. The two open shares are noise; the one that carries information stays sealed.

After every successful login the server advances the epoch and the stored commitment rotates. Old transcripts verify against nothing. Desync means re-enrollment — one command, 32 bytes, no windows.

## The Guesser

Ships in the same package as a binary target — the weapon is part of the product. Five tiers, each attacking a different assumption:

| Tier | Attack | Gate |
|------|--------|------|
| 1 | Parallel naive search, every core, every register | extrapolated full-keyspace crack ≥ 100 years on named hardware |
| 2 | Differential hill-climbing / genetic | best candidate after 10^9 evaluations indistinguishable from random |
| 3 | SAT/SMT + linear approximation | 32-bit scaled version unsolved in 24h; max linear correlation ≤ 2^-6 |
| 4 | Birthday / Pollard's rho | no cycle below the 2^32 birthday bound in 10^9 draws |
| 5 | Side-channel extraction (cache, timing, branches) | TVLA-clean over 10^6 traces; zero recoverable key correlation |

Plus the sanity inversion: the guesser must crack the 16-bit scaled version in under 60 seconds, because a harness that has never won certifies nothing.

## Usage

axiom64 is a library. No CLI, no daemon, no config.

```rust
let (privkey, pubkey) = axiom64::keygen()?;                    // random mode
let (privkey, pubkey) = axiom64::keygen_fuzzy(&mut src)?;      // noisy source, k=32
let commitment = axiom64::commitment(privkey, epoch);          // ratchet state
let proof = axiom64::prove(privkey, epoch, nonce);
assert!(axiom64::verify(&pubkey, epoch, nonce, &proof));
```

The embedder owns the transport, the server-side epoch state, and the rate limiting. axiom64 hands back a `Proof` and a bool; it does not know what SSH is.

## Spec

The full specification is in [`SPEC.md`](./SPEC.md).

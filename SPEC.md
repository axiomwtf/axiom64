# axiom64 Specification
**Version:** 0.1.0
**Ownership:** axiom64 is owned by AXIOM

---

## 1. Overview

axiom64 is an authentication scheme built from a 64-bit private key, a four-stage derivation funnel, BLAKE3 commitments, and 64-party MPC-in-the-head proofs. It has no signatures, no elliptic curves, no trusted setup, and no offline oracle.

The security claim is protocol-structural, not key-length-based: **no artifact produced or stored by axiom64 is ever offline-verifiable.** Every guess at the private key costs one live server interaction, bounded by server rate limiting. The entire spec exists to make that sentence true and testable.

The output is one package: a zero-configuration library plus its own adversarial guesser as a binary target. One repo, one `Cargo.toml`, never a workspace, never a `crates/` directory.

---

## 2. Naming

| Name | Role |
|------|------|
| `axiom64` | The library crate and the algorithm |
| `axiom.key` | Private key file: 8 raw bytes (armored: `-----BEGIN AXIOM64 PRIVATE KEY-----`) |
| `axiom.pub` | Public key file: 32 raw bytes |
| The Guesser | Adversarial binary target; five attack tiers |
| epoch | Monotonic login counter driving the ratcheted commitment |

---

## 3. Architecture

```
keygen:   [u64; 64] → [u64; 12] → [u64; 6] → u64 → blake3 → [u8; 32] pubkey
auth:     commitment(privkey, epoch, nonce) → 64-party MPC-in-the-head → Proof
```

| Component | Role |
|-----------|------|
| Funnel | Four-stage derivation: `[u64; 64]` → `[u64; 12]` → `[u64; 6]` → `u64` |
| Sketch | Fuzzy layer in stage 1; 64 lanes, k=32 tolerance, hardening pass after |
| Commitment | `blake3` of the key, domain-separated; ratcheted per epoch |
| Proof engine | 64 virtual parties, 11 rounds, nonce+epoch bound |
| Scratchpad | Memory-hardness: 256 KB L2-sized table, ~1000 dependent reads per pass |
| The Guesser | Five-tier adversarial harness; the benchmark section of this spec, executable |

---

## 4. Key Generation

### 4.1 Entropy Pool

The pool is `[u64; 64]` — 4096 bits. Random mode fills it from the OS CSPRNG. Fuzzy mode reads raw bytes from a user-supplied source (device, file) and relies on the sketch to absorb noise.

### 4.2 Fuzzy Sketch (k=32)

The pool is split into 64 lanes of 64 bits. Each lane produces a majority/parity verdict; the 64 verdicts assemble into a 64-bit sketch. Inputs differing by up to 32 scattered noise bits produce the identical sketch; the probability of two genuinely different pools colliding remains negligible (the sketch only merges inputs already ≥99% identical).

A hardening pass (full-avalanche funnel evaluation) destroys all similarity structure after the sketch. No similarity gradient survives into the key.

Random mode passes through the sketch as a no-op: uniform noise has nothing to forgive.

### 4.3 The Funnel

- Stage 1 → 2: pool absorbed into `[u64; 12]` with wrap-add, rotations, and periodic permutation.
- Stage 2: core ARX permutation — `wrapping_add`, `rotate_left` (fixed 31/17/43 plus data-dependent counts), one odd-constant multiply per round, round counter folded in (no all-zero fixed point).
- Stage 3 → `[u64; 6]`: pairs folded with rotated addition; tighter mixing rounds.
- Stage 4 → `u64`: final fold. This is the private key.

Round counts per stage are fixed constants in 0.1.0, chosen to pass §9's thresholds, not tuned further.

### 4.4 Memory-Hard Derivation

Keygen includes the scratchpad pass (§7): 256 KB table filled by the funnel, then ~1000 dependent pseudo-random reads feeding back into the state. One-time cost, sub-millisecond.

### 4.5 Information-Theoretic Note

The final keyspace is 2^64 regardless of pool width. The 4096-bit stage exists to remove RNG bias and prevent recovery of the entropy source — not to enlarge the keyspace. Resistance to grinding comes from §5–§7 and §8.

---

## 5. Commitments and the Ratchet

- Public key: `blake3("axiom64.key" || privkey)` — full 32-byte output, no truncation, version byte lives at the transport layer, not in the key.
- Epoch commitment: `blake3("axiom64.epoch" || n || privkey)` where n is the epoch counter.
- The server stores `[commitment, n]` — 40 bytes of state. Epochs start at 0 and increment after every successful login.
- The server's challenge names the current epoch; proofs bind to nonce *and* epoch. Old transcripts verify against nothing once n advances.
- The client is stateless: it learns the epoch from the challenge and derives the commitment on the fly.

**Desync policy: strict.** The server accepts only proofs against its exact current epoch. Restored backups, lost counters, and raced logins are resolved by re-enrollment (re-upload the 32-byte hash). No acceptance windows. One verification path.

**Key generation is collision-proof by construction:** pubkeys are compared on all 32 bytes; prefix agreement is meaningless; birthday-collision work is ~2^128 against a 2^64 keyspace.

---

## 6. Proofs (MPC-in-the-Head)

- The private key is split into 64 XOR shares: 63 uniform random values plus one completing share; any 63 reveal nothing.
- 64 virtual parties evaluate the proof circuit in simulation, each holding one share.
- All 64 party transcripts are committed (hash of each party's full view).
- The server challenge (derived from the nonce) seals one party and opens 63.
- The verifier checks the 63 opened transcripts for consistency with the commitments and correctness of the joint output.

**Soundness:** a fraudster without the key must guess the sealed party before committing — 1/64 per round, 11 rounds, ~2^-66 forgery probability. **Zero-knowledge:** the sealed share is the only one carrying key information, and it is never opened. The challenge comes after commitment, so no rewinding.

**Binding:** every proof embeds the nonce and epoch. Replaying any captured proof fails against the advanced epoch. Proofs are non-interactive — one auth payload, no extra round-trips.

**Size:** hundreds of bytes to a few KB (63 opened views × 11 rounds). Proofs exist only in the auth exchange and are never stored.

---

## 7. Memory-Hardness

Both keygen and verification force a scratchpad pass:

- 256 KB table (L2-sized: register-impossible, cache-resident) filled by funnel output.
- ~1000 dependent pseudo-random reads — each address depends on the previous read's output — folded back into the state.

Real verification stays sub-millisecond. Any offline grinding attempt pays RAM latency on every guess: the cost of a guess is memory-bandwidth-bound, not ALU-bound, which breaks the register-saturating and SIMD attack models the Guesser exists to test.

---

## 8. Side-Channel Posture

Secret-dependent operations — funnel evaluation over the key, share construction, scratchpad walks — are constant-time: no secret-indexed memory access, no secret-dependent branches, masked arithmetic where masking is cheap.

This is not an aspiration; it is a gate (§9, Tier 5). The Guesser attempts timing/cache/branch extraction against the real implementation and must come up empty.

---

## 9. The Guesser and Thresholds

The Guesser is a binary target in the same package. It links the library and imports whatever weapons it needs — threading, SIMD intrinsics, SAT solvers — with no dependency restrictions. The library never depends on the Guesser. A constrained attacker produces flattering numbers; the Guesser is built to be the real one.

| Tier | Attack | 0.1.0 gate |
|------|--------|------------|
| 1 | Parallel naive search, all cores, saturated registers, zero hot-loop memory | published keys/sec on named hardware; extrapolated full-keyspace crack ≥ 100 years on that hardware |
| 2 | Differential hill-climbing / genetic | best candidate after 10^9 evaluations statistically indistinguishable from a random key |
| 3 | SAT/SMT + linear approximation | 32-bit scaled version unsolved in 24h; max linear correlation ≤ 2^-6 |
| 4 | Birthday / Pollard's rho cycle finding | no cycle below the 2^32 birthday bound in 10^9 draws |
| 5 | Side-channel extraction (cache, timing, branch) | TVLA-clean over 10^6 traces; zero recoverable key correlation |
| Sanity | Inversion check | the 16-bit scaled version must fall in under 60 seconds — a harness that has never won certifies nothing |

**0.1.0 ships when every gate passes on the named hardware.** All-or-nothing: these numbers are the definition of done, not a vibe.

---

## 10. Threat Model and Post-Quantum Statement

- **Classical:** the 2^64 keyspace is grindable *if and only if* an offline oracle exists. axiom64 produces none: commitments are preimage-hard hashes, proofs verify only against the live server, and epochs kill every transcript after one use. The claim is the protocol property.
- **Post-quantum:** hash-based and ARX-only — nothing for Shor's algorithm. Grover's quadratic speedup applies to the keyspace, but Grover parallelizes against offline verification, which does not exist here. Quantum attacks die on the same property classical attacks do: there is nothing to grind.
- **Side channels:** implementation attacks are in the threat model and answered by §8, gated by Tier 5.
- **Out of scope for 0.1.0:** server-side rate-limit policy, transport wire integration (russh/OpenSSH), and enrollment trust rituals (TOFU and alternatives). The embedder owns these; §11 defines the payload they carry.

---

## 11. Wire Format

```
public key:    [hash:32]                                     — 32 raw bytes
auth payload:  [hash:32][nonce_echo:8][epoch:8][proof:var]   — proof length-prefixed, last
```

- Encoding (base64, hex) is a transport concern. The key is 8 naked private bytes and 32 naked public bytes underneath any encoding.
- `nonce_echo` binds the proof to the server's challenge; `epoch` binds it to the ratchet state.
- The proof field is last and length-prefixed so future proof constructions can grow without breaking parsers.

---

## 12. API

```rust
pub fn keygen() -> Result<(u64, [u8; 32])>
pub fn keygen_fuzzy(src: impl Read) -> Result<(u64, [u8; 32])>
pub fn commitment(priv: u64, epoch: u64) -> [u8; 32]
pub fn prove(priv: u64, epoch: u64, nonce: u64) -> Proof
pub fn verify(pub: &[u8; 32], epoch: u64, nonce: u64, proof: &Proof) -> bool
```

Everything else is private. No CLI, no daemon, no config files, no state on disk beyond the two key files. The client is stateless; the ratchet lives on the server.

---

## 13. Dependencies

Library: `blake3`, `getrandom`. The Guesser binary: unrestricted, judged only by §9. The package is a single `Cargo.toml` with one lib target and one bin target — never a workspace, never a `crates/` directory.

---

## 14. Notes

- axiom64 is owned by AXIOM. The house rule applies: companion processes and sidecars count as bugs; there are none.
- Every number in §9 is measured on named hardware with the methodology published alongside it. Bold claims, measured receipts.
- Round counts, rotation constants, and mix constants are fixed constants of 0.1.0. They are chosen by the Guesser, not by taste: the config that passes every gate ships; nothing ships on intuition.
- Integration surfaces (russh, server storage, rate limiting) are caller territory. axiom64 is a `Proof` and a bool.

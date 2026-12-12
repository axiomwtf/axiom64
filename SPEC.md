# axiom64 Specification
**Version:** 0.1.0
**Ownership:** axiom64 is owned by AXIOM

---

## 1. Overview

axiom64 is an authentication scheme built from a 64-bit private key, a four-stage derivation funnel, two-layer commitments, and 64-party MPC-in-the-head proofs. It has no signatures, no elliptic curves, no trusted setup.

The security claim is protocol-structural, not key-length-based: **no artifact produced or stored by axiom64 is ever cheaply offline-verifiable.** Every offline test of a key guess — against a leaked server database or against a captured transcript — costs one full memory-hard KDF evaluation: gigabyte-scale memory and on the order of 100 ms per guess. The keyspace is 2^64; the KDF is what stands between a leaked commitment and a successful grind. The entire spec exists to make that sentence true and testable.

The output is one package: a zero-configuration library plus its own adversarial guesser as a binary target. One repo, one `Cargo.toml`, never a workspace, never a `crates/` directory.

---

## 2. Naming

| Name | Role |
|------|------|
| `axiom64` | The library crate and the algorithm |
| `axiom.key` | Private key file: 8 raw bytes (armored: `-----BEGIN AXIOM64 PRIVATE KEY-----`) |
| `axiom.pub` | Enrollment commitment file: 32 raw bytes (the stored KDF commitment, never a bare hash) |
| fast binding | `c_fast` = the 32-byte blake3 of the key; lives only inside the auth payload, never stored server-side |
| The Guesser | Adversarial binary target; five attack tiers |
| epoch | Monotonic login counter driving the ratcheted commitment |

---

## 3. Architecture

```
keygen:   [u64; 64] → [u64; 12] → [u64; 6] → u64 → blake3 → Argon2id → [u8; 32] commitment
auth:     commitment(c_fast, epoch, nonce) → 64-party MPC-in-the-head → Proof
```

| Component | Role |
|-----------|------|
| Funnel | Four-stage derivation: `[u64; 64]` → `[u64; 12]` → `[u64; 6]` → `u64` |
| Sketch | Fuzzy layer in stage 1; 64 lanes, k=32 tolerance, hardening pass after |
| Fast binding | `blake3` of the key; circuit-friendly, transient, never stored |
| Stored commitment | Argon2id over the fast binding; the only server-side artifact; the grinding target |
| Proof engine | 64 virtual parties, 11 rounds, nonce+epoch bound |
| Scratchpad | Memory-hardness inside the funnel: 256 KB L2-sized table, ~1000 dependent reads per pass |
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

Keygen includes the scratchpad pass (§7): 256 KB table filled by the funnel, then ~1000 dependent pseudo-random reads feeding back into the state. This pass protects the funnel against register- and SIMD-only attacks; it is **not** the grinding defense. The grinding defense is the stored commitment (§5): the 256 KB scratchpad fits in on-chip SRAM on GPUs and ASICs and must never be relied on as the cost of a key guess.

### 4.5 Information-Theoretic Note

The final keyspace is 2^64 regardless of pool width. The 4096-bit stage exists to remove RNG bias and prevent recovery of the entropy source — not to enlarge the keyspace. Resistance to grinding comes from §5's KDF cost and the protocol properties of §6; the scratchpad (§7) is a secondary cost multiplier against hardware-specific attack models.

---

## 5. Commitments and the Ratchet

The commitment is **two-layer**. The layering exists because a bare fast hash of a 64-bit key is a free offline oracle: `blake3` runs at ~10^10 evaluations per second per GPU, so a leaked 32-byte hash would fall to a fleet in days. The fast layer exists because the proof circuit (§6) can only bind to a circuit-friendly hash — a gigabyte-scale KDF cannot be evaluated inside an MPC circuit.

**Layer 1 — fast binding (transient, never stored):**

```
c_fast = blake3("axiom64.key" || privkey)      — full 32-byte output, no truncation
```

`c_fast` is the public statement the proof circuit demonstrates knowledge of. It is transmitted only inside the auth payload, consumed by the server at verification time, and never persisted.

**Layer 2 — stored commitment (the only server-side artifact):**

```
C_n = Argon2id(password = c_fast,
               salt     = "axiom64.epoch" || n (little-endian u64),
               m = 1 GiB, t = 4, p = 1, 32-byte output)
```

The server stores `[C_n, n]` — 40 bytes of state. Epochs start at 0 and increment after every successful login; after a successful login the server recomputes `C_{n+1}` from the `c_fast` it just verified. The KDF parameters are fixed constants of 0.1.0, tuned so one evaluation costs ≥ 100 ms and ≥ 1 GiB of memory on the named hardware of §9's receipts.

**Why the layering closes the oracle:** an attacker holding a leaked `[C_n, n]` tests a key guess `x` by computing `c_fast' = blake3(x)` and then `Argon2id(c_fast', n)`. The blake3 step filters nothing — `Argon2id` is the comparison, and it must run for every candidate. Precomputation and rainbow tables do not help: enumerating the 2^64 possible `c_fast` values through the KDF *is* the full keyspace grind. One guess = one gigabyte-scale KDF, ~10^-1 s on named hardware.

**The server's challenge names the current epoch; proofs bind to nonce *and* epoch.** Old transcripts verify against nothing once n advances — and the leaked-commitment grind must restart per epoch salt.

**The client is stateless:** it learns the epoch from the challenge and derives everything on the fly. Proving costs one blake3 plus the MPC simulation; the 100 ms KDF cost is paid server-side, once per login.

**Desync policy: strict.** The server accepts only proofs against its exact current epoch. Restored backups, lost counters, and raced logins are resolved by re-enrollment (re-upload the 32-byte commitment). No acceptance windows. One verification path.

**Key generation is collision-proof by construction:** commitments are compared on all 32 bytes; prefix agreement is meaningless; birthday-collision work is ~2^128 against a 2^64 keyspace.

---

## 6. Proofs (MPC-in-the-Head)

- The proof's public statement is knowledge of `privkey` such that `blake3("axiom64.key" || privkey) = c_fast`, where `c_fast` is the fast binding carried in the payload. The circuit is blake3 (ARX-only, circuit-friendly); the KDF is deliberately outside the circuit — the server links `c_fast` to `C_n` with one Argon2id evaluation after the proof checks out.
- The private key is split into 64 XOR shares: 63 uniform random values plus one completing share; any 63 reveal nothing.
- 64 virtual parties evaluate the proof circuit in simulation, each holding one share.
- All 64 party transcripts are committed (hash of each party's full view).
- The server challenge (derived from the nonce and the round commitments) seals one party and opens 63.
- The verifier checks the 63 opened transcripts for consistency with the commitments and the committed output shares, and checks the joint output against `c_fast`.

**Soundness:** a fraudster without the key must guess the sealed party before committing — 1/64 per round, 11 rounds, ~2^-66 forgery probability. **Zero-knowledge:** the sealed party's completing input share is the only key-correlated value in play, and it is never opened; the 63 opened views are tape-derived noise. The challenge comes after commitment, so no rewinding.

**Binding:** every proof embeds the nonce and epoch. Replaying any captured proof fails against the advanced epoch. Proofs are non-interactive — one auth payload, no extra round-trips.

**Size:** measured in 0.1.0 and published with the receipts (§14). The 63-opened-views structure, not a size target, is the contract; if the honest construction exceeds a few KB, the receipts say so and the number ships.

---

## 7. Memory-Hardness

Two independent layers, with distinct jobs:

- **Funnel scratchpad (keygen + verification of derivation):** 256 KB table (L2-sized: register-impossible, cache-resident) filled by funnel output, then ~1000 dependent pseudo-random reads — each address depends on the previous read's output — folded back into the state. This breaks register-saturating and SIMD attack models on the derivation itself. It does **not** price a key guess: 256 KB fits in on-chip SRAM on GPUs and ASICs.
- **Commitment KDF (§5):** Argon2id at 1 GiB / t=4 per evaluation. This is the layer that prices offline grinding: each guess streams gigabytes through memory, making the attack memory-bandwidth-bound at a scale no on-chip SRAM absorbs.

Real logins pay the KDF once server-side (~100 ms) and stay well under a second end to end. Offline grinding pays it per guess, 2^64 times.

---

## 8. Side-Channel Posture

Secret-dependent operations — funnel evaluation over the key, share construction, scratchpad walks — are constant-time: no secret-indexed memory access, no secret-dependent branches, masked arithmetic where masking is cheap. The KDF uses a studied Argon2id implementation.

This is not an aspiration; it is a gate (§9, Tier 5). The Guesser attempts timing/cache/branch extraction against the real implementation and must come up empty.

---

## 9. The Guesser and Thresholds

The Guesser is a binary target in the same package. It links the library and imports whatever weapons it needs — threading, SIMD intrinsics, SAT solvers, KDF implementations — with no dependency restrictions. The library never depends on the Guesser. A constrained attacker produces flattering numbers; the Guesser is built to be the real one, and its Tier 1 attacks the *stored commitment offline*, not the online protocol — a harness that only models online guessing would pass gates on a broken design.

| Tier | Attack | 0.1.0 gate |
|------|--------|------------|
| 1 | **Offline grinding of the stored commitment**: parallel Argon2id preimage search over a leaked `[C_n, n]`, all cores, memory bandwidth saturated, on GPU-class hardware if available | published KDF guesses/sec on named hardware; extrapolated full-keyspace crack ≥ 100 years on that hardware |
| 2 | Differential hill-climbing / genetic against the fast binding | best candidate after 10^9 evaluations statistically indistinguishable from a random key |
| 3 | SAT/SMT + linear approximation of the proof circuit | 32-bit scaled version unsolved in 24h; max linear correlation ≤ 2^-6 |
| 4 | Birthday / Pollard's rho cycle finding on the funnel | no cycle below the 2^32 birthday bound in 10^9 draws |
| 5 | Side-channel extraction (cache, timing, branch) | TVLA-clean over 10^6 traces; zero recoverable key correlation |
| Sanity | Inversion check | the 16-bit scaled version must fall in under 60 seconds — a harness that has never won certifies nothing |

**0.1.0 ships when every gate passes on the named hardware.** All-or-nothing: these numbers are the definition of done, not a vibe.

---

## 10. Threat Model and Post-Quantum Statement

- **Classical:** the 2^64 keyspace is grindable *if and only if* a cheap offline oracle exists. axiom64's stored commitment is an offline oracle whose per-guess price is a 1 GiB Argon2id evaluation (~10^-1 s on named hardware): the full keyspace costs on the order of 10^8 GPU-years before rate limiting, epochs, or live-server interaction enter the picture. The claim is quantified, not absolute: the fast binding alone would be a free oracle, which is exactly why it is never stored (§5).
- **Post-quantum:** hash-based and ARX-only primitives, plus Argon2id — nothing for Shor's algorithm. Grover's quadratic speedup applies to the keyspace in principle, but Grover parallelizes against cheap offline verification, and each oracle call here is a gigabyte-scale memory-hard evaluation; the area-time cost of quantizing Argon2id's memory loop erases the quadratic advantage in practice. Quantum attacks die on the same property classical attacks do: nothing cheap to grind.
- **Side channels:** implementation attacks are in the threat model and answered by §8, gated by Tier 5.
- **Out of scope for 0.1.0:** server-side rate-limit policy, transport wire integration (russh/OpenSSH), and enrollment trust rituals (TOFU and alternatives). The embedder owns these; §11 defines the payload they carry.

---

## 11. Wire Format

```
enrollment:    [commitment:32]                               — C_0, the Argon2id output, 32 raw bytes
auth payload:  [c_fast:32][nonce_echo:8][epoch:8][proof:var] — proof length-prefixed, last
```

- Encoding (base64, hex) is a transport concern. The key is 8 naked private bytes underneath any encoding; `c_fast` is 32 naked bytes; the stored commitment is 32 naked bytes.
- `c_fast` binds the proof to the key and lets the server recompute the ratchet; it is transient and must never be logged or persisted.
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

- `keygen` returns the private key and the epoch-0 stored commitment `C_0` — the enrollment artifact written to `axiom.pub`.
- `commitment` computes the stored commitment `C_n` for any epoch (one KDF evaluation, ~100 ms).
- `verify` checks the proof against the `c_fast` embedded in it, recomputes the stored commitment from that `c_fast` and the epoch, and compares against `pub`. One KDF per verification; logins are ~100 ms server-side, not sub-millisecond — that claim died with the bare-hash commitment and the receipts say so.

Everything else is private. No CLI, no daemon, no config files, no state on disk beyond the two key files. The client is stateless; the ratchet lives on the server.

---

## 13. Dependencies

Library: `blake3`, `getrandom`, `argon2`. The Guesser binary: unrestricted, judged only by §9. The package is a single `Cargo.toml` with one lib target and one bin target — never a workspace, never a `crates/` directory.

---

## 14. Notes

- axiom64 is owned by AXIOM. The house rule applies: companion processes and sidecars count as bugs; there are none.
- Every number in §9 is measured on named hardware with the methodology published alongside it. Bold claims, measured receipts.
- Round counts, rotation constants, mix constants, and the KDF parameters of §5 are fixed constants of 0.1.0. They are chosen by the Guesser, not by taste: the config that passes every gate ships; nothing ships on intuition.
- Integration surfaces (russh, server storage, rate limiting) are caller territory. axiom64 is a `Proof` and a bool.

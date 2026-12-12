//! axiom64: 64-bit keys, 32-byte commitments, nothing cheap to grind.
//!
//! The private key is one `u64`. What the server stores is a 32-byte Argon2id
//! commitment (1 GiB, ~100 ms per evaluation). Authentication is a 64-party
//! MPC-in-the-head proof bound to a fresh server nonce and the ratcheting
//! epoch. See SPEC.md for the full specification.

#[doc(hidden)]
pub mod circuit;
#[doc(hidden)]
pub mod commit;
pub mod error;
#[doc(hidden)]
pub mod funnel;
#[doc(hidden)]
pub mod proof;
#[doc(hidden)]
pub mod sketch;
pub mod wire;

pub use error::{Error, Result};
pub use proof::{ NUM_EXECUTIONS, NUM_PARTIES, Proof, RoundProof };
pub use wire::{
    auth_payload_bytes, auth_payload_parse, enrollment_bytes, enrollment_commitment,
    proof_from_bytes, proof_to_bytes, ENROLLMENT_LEN,
};

use std::io::Read;

const POOL_BYTES: usize = 512;

/// Generates a key from the OS CSPRNG and returns `(privkey, C_0)`.
pub fn keygen() -> Result<(u64, [u8; 32])> {
    let mut buf = [0u8; POOL_BYTES];
    getrandom::fill(&mut buf)?;
    let (key, _) = derive_from_pool(&pool_from_bytes(&buf), None);
    let c0 = commit::commitment(key, 0)?;
    Ok((key, c0))
}

/// Generates a key from a noisy entropy source with k=32 noise tolerance.
///
/// Reads at least 512 bytes from `src`; additional bytes are absorbed. Sources
/// differing by up to 32 scattered noise bits produce the identical key.
pub fn keygen_fuzzy(mut src: impl Read) -> Result<(u64, [u8; 32])> {
    let mut first = [0u8; POOL_BYTES];
    src.read_exact(&mut first)
        .map_err(|e| short_source(e, POOL_BYTES))?;
    let mut pool = pool_from_bytes(&first);
    let mut extra = [0u8; POOL_BYTES];
    loop {
        match src.read(&mut extra) {
            Ok(0) => break,
            Ok(n) => {
                for (i, b) in extra[..n].iter().enumerate() {
                    let lane = i % 64;
                    pool[lane] ^= u64::from(*b) << ((i / 64 * 8) % 64);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    let sk = sketch::sketch(&pool);
    let (key, _) = derive_from_pool(&sketch::expand(sk), Some(sk));
    let c0 = commit::commitment(key, 0)?;
    Ok((key, c0))
}

fn short_source(e: std::io::Error, need: usize) -> Error {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Error::ShortSource { got: 0, need }
    } else {
        Error::Io(e)
    }
}

fn pool_from_bytes(bytes: &[u8; POOL_BYTES]) -> [u64; 64] {
    let mut pool = [0u64; 64];
    for (lane, slot) in pool.iter_mut().enumerate() {
        let mut w = [0u8; 8];
        w.copy_from_slice(&bytes[lane * 8..lane * 8 + 8]);
        *slot = u64::from_le_bytes(w);
    }
    pool
}

fn derive_from_pool(pool: &[u64; 64], _sk: Option<u64>) -> (u64, ()) {
    (funnel::derive(pool), ())
}

/// Computes the stored commitment `C_n` for any epoch (one KDF evaluation,
/// ~100 ms and 1 GiB).
///
/// Panics only if the 1 GiB KDF allocation itself fails, which is fatal for
/// the process anyway; see [`commit::commitment`] for the fallible form.
#[must_use]
pub fn commitment(key: u64, epoch: u64) -> [u8; 32] {
    commit::commitment(key, epoch).expect("1 GiB KDF allocation")
}

/// Builds the non-interactive authentication proof bound to `epoch` and `nonce`.
pub fn prove(key: u64, epoch: u64, nonce: u64) -> Proof {
    proof::prove(key, epoch, nonce)
}

/// Verifies a proof against the enrollment commitment `pub_`.
///
/// Checks the MPC-in-the-head proof against the `c_fast` embedded in it, then
/// recomputes the stored commitment from that `c_fast` and the epoch and
/// compares against `pub_`. One KDF evaluation per verification (~100 ms).
#[must_use]
pub fn verify(pub_: &[u8; 32], epoch: u64, nonce: u64, proof: &Proof) -> bool {
    if !proof::verify_proof(proof, epoch, nonce) {
        return false;
    }
    match commit::commitment_from(&proof.c_fast, epoch) {
        Ok(c) => c == *pub_,
        Err(_) => false,
    }
}

/// Serializes an auth payload: `[c_fast:32][nonce_echo:8][epoch:8][proof:var]`.
#[must_use]
pub fn auth_payload(proof: &Proof, nonce: u64, epoch: u64) -> Vec<u8> {
    wire::auth_payload_bytes(proof, nonce, epoch)
}

/// Parses an auth payload produced by [`auth_payload`].
pub fn parse_auth_payload(bytes: &[u8]) -> Option<(Proof, u64, u64)> {
    wire::auth_payload_parse(bytes)
}

use argon2::{Algorithm, Argon2, Params, Version};

pub const KEY_DOMAIN: &[u8] = b"axiom64.key";
pub const EPOCH_SALT_PREFIX: &[u8] = b"axiom64.epoch";
pub const MEM_KIB: u32 = 1 << 20;
pub const TIME_COST: u32 = 4;
pub const LANES: u32 = 1;

use crate::error::Result;

#[must_use]
pub fn fast_binding(key: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(KEY_DOMAIN);
    h.update(&key.to_le_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finalize().as_bytes());
    out
}

fn epoch_salt(epoch: u64) -> [u8; 21] {
    let mut salt = [0u8; 21];
    salt[..EPOCH_SALT_PREFIX.len()].copy_from_slice(EPOCH_SALT_PREFIX);
    salt[EPOCH_SALT_PREFIX.len()..].copy_from_slice(&epoch.to_le_bytes());
    salt
}

fn argon2id(c_fast: &[u8; 32], epoch: u64, mem_kib: u32, t_cost: u32) -> Result<[u8; 32]> {
    let params = Params::new(mem_kib, t_cost, LANES, Some(32))?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a.hash_password_into(c_fast, &epoch_salt(epoch), &mut out)?;
    Ok(out)
}

pub fn commitment(key: u64, epoch: u64) -> Result<[u8; 32]> {
    commitment_from(&fast_binding(key), epoch)
}

pub fn commitment_from(c_fast: &[u8; 32], epoch: u64) -> Result<[u8; 32]> {
    argon2id(c_fast, epoch, MEM_KIB, TIME_COST)
}


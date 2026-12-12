use crate::proof::{Proof, RoundProof};

pub const ENROLLMENT_LEN: usize = 32;

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    if *off + 4 > buf.len() {
        return None;
    }
    let v = u32::from_le_bytes(buf[*off..*off + 4].try_into().ok()?);
    *off += 4;
    Some(v)
}

fn read_arr<const N: usize>(buf: &[u8], off: &mut usize) -> Option<[u8; N]> {
    if *off + N > buf.len() {
        return None;
    }
    let mut a = [0u8; N];
    a.copy_from_slice(&buf[*off..*off + N]);
    *off += N;
    Some(a)
}

fn put_proof_body(out: &mut Vec<u8>, proof: &Proof) {
    out.extend_from_slice(&proof.h_star);
    put_u32(out, proof.rounds.len() as u32);
    for rp in &proof.rounds {
        put_u32(out, rp.seeds.len() as u32);
        for s in &rp.seeds {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&rp.sealed_com);
        out.extend_from_slice(&rp.masked_inputs);
        put_u32(out, rp.msgs.len() as u32);
        out.extend_from_slice(&rp.msgs);
        put_u32(out, rp.aux.len() as u32);
        out.extend_from_slice(&rp.aux);
    }
}

fn read_proof_body(buf: &[u8], off: &mut usize) -> Option<Proof> {
    let h_star = read_arr::<32>(buf, off)?;
    let nrounds = read_u32(buf, off)?;
    let mut rounds = Vec::with_capacity(nrounds.min(1024) as usize);
    for _ in 0..nrounds {
        let nseeds = read_u32(buf, off)?;
        let mut seeds = Vec::with_capacity(nseeds.min(1024) as usize);
        for _ in 0..nseeds {
            seeds.push(read_arr::<16>(buf, off)?);
        }
        let sealed_com = read_arr::<32>(buf, off)?;
        let masked_inputs = read_arr::<8>(buf, off)?;
        let mlen = read_u32(buf, off)? as usize;
        if *off + mlen > buf.len() {
            return None;
        }
        let msgs = buf[*off..*off + mlen].to_vec();
        *off += mlen;
        let alen = read_u32(buf, off)? as usize;
        if *off + alen > buf.len() {
            return None;
        }
        let aux = buf[*off..*off + alen].to_vec();
        *off += alen;
        rounds.push(RoundProof { seeds, sealed_com, masked_inputs, msgs, aux });
    }
    Some(Proof { c_fast: [0; 32], h_star, rounds })
}

#[must_use]
pub fn enrollment_bytes(commitment: &[u8; 32]) -> Vec<u8> {
    commitment.to_vec()
}

pub fn enrollment_commitment(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() != ENROLLMENT_LEN {
        return None;
    }
    let mut c = [0u8; 32];
    c.copy_from_slice(bytes);
    Some(c)
}

#[must_use]
pub fn proof_to_bytes(proof: &Proof) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&proof.c_fast);
    put_proof_body(&mut out, proof);
    out
}

pub fn proof_from_bytes(bytes: &[u8]) -> Option<Proof> {
    let mut off = 0usize;
    let c_fast = read_arr::<32>(bytes, &mut off)?;
    let mut proof = read_proof_body(bytes, &mut off)?;
    proof.c_fast = c_fast;
    Some(proof)
}

#[must_use]
pub fn auth_payload_bytes(proof: &Proof, nonce: u64, epoch: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&proof.c_fast);
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(&epoch.to_le_bytes());
    put_proof_body(&mut out, proof);
    out
}

pub fn auth_payload_parse(bytes: &[u8]) -> Option<(Proof, u64, u64)> {
    let mut off = 0usize;
    let c_fast = read_arr::<32>(bytes, &mut off)?;
    let nonce = u64::from_le_bytes(read_arr::<8>(bytes, &mut off)?);
    let epoch = u64::from_le_bytes(read_arr::<8>(bytes, &mut off)?);
    let mut proof = read_proof_body(bytes, &mut off)?;
    proof.c_fast = c_fast;
    Some((proof, nonce, epoch))
}

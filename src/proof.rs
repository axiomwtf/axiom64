use blake3::Hasher;

use crate::circuit::{self, Circuit, Op, CONST_FALSE, CONST_TRUE, NUM_INPUTS};

pub const NUM_PARTIES: usize = 64;
pub const NUM_EXECUTIONS: usize = 11;
pub const SEED_BYTES: usize = 16;
const AUX_PARTY: usize = NUM_PARTIES - 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundProof {
    pub seeds: Vec<[u8; SEED_BYTES]>,
    pub sealed_com: [u8; 32],
    pub masked_inputs: [u8; 8],
    pub msgs: Vec<u8>,
    pub aux: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub c_fast: [u8; 32],
    pub h_star: [u8; 32],
    pub rounds: Vec<RoundProof>,
}

fn tape_bytes(seed: &[u8; SEED_BYTES], exec: usize, party: usize, out: &mut [u8]) {
    let mut h = Hasher::new();
    h.update(b"axiom64.tape");
    h.update(&(exec as u32).to_le_bytes());
    h.update(&(party as u32).to_le_bytes());
    h.update(seed);
    h.finalize_xof().fill(out);
}

fn commit_state(exec: usize, party: usize, seed: &[u8; SEED_BYTES], aux: Option<&[u8]>) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"axiom64.com");
    h.update(&(exec as u32).to_le_bytes());
    h.update(&(party as u32).to_le_bytes());
    h.update(seed);
    if let Some(a) = aux {
        h.update(&(a.len() as u32).to_le_bytes());
        h.update(a);
    }
    *h.finalize().as_bytes()
}

fn hprime(exec: usize, masked_inputs: &[u8; 8], msgs: &[&[u8]]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"axiom64.hprime");
    h.update(&(exec as u32).to_le_bytes());
    h.update(masked_inputs);
    for m in msgs.iter() {
        h.update(m);
    }
    *h.finalize().as_bytes()
}

fn hstar(nonce: u64, epoch: u64, c_fast: &[u8; 32], hs: &[[u8; 32]], hps: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"axiom64.hstar");
    h.update(&nonce.to_le_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(c_fast);
    for x in hs {
        h.update(x);
    }
    for x in hps {
        h.update(x);
    }
    *h.finalize().as_bytes()
}

fn sealed_parties(h_star: &[u8; 32]) -> [usize; NUM_EXECUTIONS] {
    let mut ps = [0usize; NUM_EXECUTIONS];
    for (j, p) in ps.iter_mut().enumerate() {
        let off = j * 6;
        let byte = h_star[off / 8];
        let next = h_star[off / 8 + 1];
        *p = (((u16::from(byte) | (u16::from(next) << 8)) >> (off % 8)) & 0x3F) as usize;
    }
    ps
}

fn opened_order(sealed: usize) -> Vec<usize> {
    (0..NUM_PARTIES).filter(|i| *i != sealed).collect()
}

fn bit(bytes: &[u8], idx: usize) -> bool {
    (bytes[idx / 8] >> (idx % 8)) & 1 == 1
}

fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            out[i / 8] |= 1 << (i % 8);
        }
    }
    out
}

fn msg_len_bytes(num_ands: usize) -> usize {
    (num_ands + 1).div_ceil(8)
}

fn tape_len(num_ands: usize) -> usize {
    8 + 2 * num_ands.div_ceil(8)
}

fn party_tape(seed: &[u8; SEED_BYTES], exec: usize, party: usize, num_ands: usize) -> Vec<u8> {
    let mut buf = vec![0u8; tape_len(num_ands)];
    tape_bytes(seed, exec, party, &mut buf);
    buf
}

fn party_msgs(party: usize, s_rec: &[u64], lam_out: u64, num_ands: usize) -> Vec<u8> {
    let mut bits = Vec::with_capacity(num_ands + 1);
    for s in s_rec {
        bits.push((s >> party) & 1 == 1);
    }
    bits.push((lam_out >> party) & 1 == 1);
    pack_bits(&bits)
}

fn lam_read(w: u32, lam_in: &[u64; NUM_INPUTS], lam_ops: &[u64]) -> u64 {
    match w {
        CONST_FALSE | CONST_TRUE => 0,
        v if (v as usize) < NUM_INPUTS => lam_in[v as usize],
        v => lam_ops[v as usize - NUM_INPUTS],
    }
}

fn zhat_read(w: u32, zhat_in: &[bool; NUM_INPUTS], zhat_ops: &[bool]) -> bool {
    match w {
        CONST_FALSE => false,
        CONST_TRUE => true,
        v if (v as usize) < NUM_INPUTS => zhat_in[v as usize],
        v => zhat_ops[v as usize - NUM_INPUTS],
    }
}

struct PartyShares {
    lam_in: Vec<[bool; NUM_INPUTS]>,
    lam_andout: Vec<Vec<bool>>,
    lam_ab: Vec<Vec<bool>>,
}

fn collect_shares(
    tapes: &[Option<Vec<u8>>],
    num_ands: usize,
    include: &[bool; NUM_PARTIES],
) -> PartyShares {
    let mut lam_in = Vec::with_capacity(NUM_PARTIES);
    let mut lam_andout = Vec::with_capacity(NUM_PARTIES);
    let mut lam_ab = Vec::with_capacity(NUM_PARTIES);
    for p in 0..NUM_PARTIES {
        if !include[p] {
            lam_in.push([false; NUM_INPUTS]);
            lam_andout.push(vec![false; num_ands]);
            lam_ab.push(vec![false; num_ands]);
            continue;
        }
        let t = tapes[p].as_ref().expect("tape for included party");
        let mut pin = [false; NUM_INPUTS];
        for (k, slot) in pin.iter_mut().enumerate() {
            *slot = bit(t, k);
        }
        let mut pout = vec![false; num_ands];
        let mut pab = vec![false; num_ands];
        for g in 0..num_ands {
            pout[g] = bit(t, NUM_INPUTS + g);
            if p != AUX_PARTY {
                pab[g] = bit(t, NUM_INPUTS + num_ands + g);
            }
        }
        lam_in.push(pin);
        lam_andout.push(pout);
        lam_ab.push(pab);
    }
    PartyShares { lam_in, lam_andout, lam_ab }
}

struct Masks {
    lam_in: [u64; NUM_INPUTS],
    lam_ops: Vec<u64>,
    lam_ab: Vec<u64>,
    aux: Vec<bool>,
}

/// How the aux party's lambda_{alpha,beta} correction bits are obtained.
enum AuxMode<'a> {
    /// Prover: all parties present, compute the correction bits.
    Compute,
    /// Verifier with aux opened: use the correction bits carried in the proof.
    Given(&'a [bool]),
    /// Verifier with aux sealed: the correction stays hidden in the commitment.
    Hidden,
}

fn build_masks(
    circuit: &Circuit,
    and_ops: &[usize],
    shares: &PartyShares,
    mode: AuxMode<'_>,
) -> Masks {
    let num_ands = and_ops.len();
    let mut lam_in = [0u64; NUM_INPUTS];
    for k in 0..NUM_INPUTS {
        for (p, s) in shares.lam_in.iter().enumerate() {
            if s[k] {
                lam_in[k] |= 1 << p;
            }
        }
    }
    let mut lam_andout = vec![0u64; num_ands];
    for g in 0..num_ands {
        for (p, s) in shares.lam_andout.iter().enumerate() {
            if s[g] {
                lam_andout[g] |= 1 << p;
            }
        }
    }
    let mut lam_ab_prg = vec![0u64; num_ands];
    for g in 0..num_ands {
        for (p, s) in shares.lam_ab.iter().enumerate() {
            if p != AUX_PARTY && s[g] {
                lam_ab_prg[g] |= 1 << p;
            }
        }
    }
    let mut lam_ops = vec![0u64; circuit.ops.len()];
    let mut lam_ab = vec![0u64; num_ands];
    let mut aux = vec![false; num_ands];
    let mut g = 0usize;
    for (op_idx, op) in circuit.ops.iter().enumerate() {
        match *op {
            Op::Xor(a, b) => {
                lam_ops[op_idx] =
                    lam_read(a, &lam_in, &lam_ops) ^ lam_read(b, &lam_in, &lam_ops);
            }
            Op::And(a, b) => {
                lam_ops[op_idx] = lam_andout[g];
                match mode {
                    AuxMode::Compute => {
                        let la = lam_read(a, &lam_in, &lam_ops);
                        let lb = lam_read(b, &lam_in, &lam_ops);
                        let true_ab = la.count_ones() % 2 == 1 && lb.count_ones() % 2 == 1;
                        aux[g] = true_ab ^ (lam_ab_prg[g].count_ones() % 2 == 1);
                        lam_ab[g] = lam_ab_prg[g] | if aux[g] { 1 << AUX_PARTY } else { 0 };
                    }
                    AuxMode::Given(given) => {
                        aux[g] = given[g];
                        lam_ab[g] = lam_ab_prg[g] | if given[g] { 1 << AUX_PARTY } else { 0 };
                    }
                    AuxMode::Hidden => {
                        aux[g] = false;
                        lam_ab[g] = lam_ab_prg[g];
                    }
                }
                g += 1;
            }
        }
    }
    Masks { lam_in, lam_ops, lam_ab, aux }
}

fn walk(
    circuit: &Circuit,
    and_ops: &[usize],
    masks: &Masks,
    zhat_in: &[bool; NUM_INPUTS],
    sealed: Option<&[u8]>,
) -> (Vec<u64>, u64, bool) {
    let num_ands = and_ops.len();
    let mut zhat_ops = vec![false; circuit.ops.len()];
    let mut s_part = vec![0u64; num_ands];
    let mut g = 0usize;
    for (op_idx, op) in circuit.ops.iter().enumerate() {
        match *op {
            Op::Xor(a, b) => {
                let za = zhat_read(a, zhat_in, &zhat_ops);
                let zb = zhat_read(b, zhat_in, &zhat_ops);
                zhat_ops[op_idx] = za ^ zb;
            }
            Op::And(a, b) => {
                let za = zhat_read(a, zhat_in, &zhat_ops);
                let zb = zhat_read(b, zhat_in, &zhat_ops);
                let la = lam_read(a, &masks.lam_in, &masks.lam_ops);
                let lb = lam_read(b, &masks.lam_in, &masks.lam_ops);
                let lg = masks.lam_ops[op_idx];
                let ma = u64::from(za).wrapping_neg();
                let mb = u64::from(zb).wrapping_neg();
                let s = (lb & ma) ^ (la & mb) ^ masks.lam_ab[g] ^ lg;
                s_part[g] = s;
                let sealed_bit = sealed.map(|m| bit(m, g)).unwrap_or(false);
                zhat_ops[op_idx] = (s.count_ones() % 2 == 1) ^ sealed_bit ^ (za & zb);
                g += 1;
            }
        }
    }
    let lam_out = lam_read(circuit.output, &masks.lam_in, &masks.lam_ops);
    let zhat_out = zhat_read(circuit.output, zhat_in, &zhat_ops);
    let sealed_out = sealed.map(|m| bit(m, num_ands)).unwrap_or(false);
    let z_out = zhat_out ^ (lam_out.count_ones() % 2 == 1) ^ sealed_out;
    (s_part, lam_out, z_out)
}

struct ExecRecord {
    seeds: Vec<[u8; SEED_BYTES]>,
    coms: Vec<[u8; 32]>,
    msgs: Vec<Vec<u8>>,
    masked_inputs: [u8; 8],
    aux_bits: Vec<bool>,
}

pub fn prove(key: u64, epoch: u64, nonce: u64) -> Proof {
    let c_fast = crate::commit::fast_binding(key);
    let circuit = circuit::build_preimage(&c_fast);
    let and_ops = circuit::and_gate_indices(&circuit);
    let num_ands = circuit.num_ands;
    let mut w_bits = [false; NUM_INPUTS];
    for (k, w) in w_bits.iter_mut().enumerate() {
        *w = (key >> k) & 1 == 1;
    }
    let mut seed_flat = vec![0u8; SEED_BYTES * NUM_PARTIES * NUM_EXECUTIONS];
    getrandom::fill(&mut seed_flat).expect("os entropy unavailable");
    let mut records = Vec::with_capacity(NUM_EXECUTIONS);
    let mut hs = Vec::with_capacity(NUM_EXECUTIONS);
    let mut hps = Vec::with_capacity(NUM_EXECUTIONS);
    let all: Vec<usize> = (0..NUM_PARTIES).collect();
    let include = [true; NUM_PARTIES];
    for j in 0..NUM_EXECUTIONS {
        let seeds: Vec<[u8; SEED_BYTES]> = (0..NUM_PARTIES)
            .map(|p| {
                let mut s = [0u8; SEED_BYTES];
                s.copy_from_slice(&seed_flat[(j * NUM_PARTIES + p) * SEED_BYTES..][..SEED_BYTES]);
                s
            })
            .collect();
        let tapes: Vec<Option<Vec<u8>>> = (0..NUM_PARTIES)
            .map(|p| Some(party_tape(&seeds[p], j, p, num_ands)))
            .collect();
        let shares = collect_shares(&tapes, num_ands, &include);
        let masks = build_masks(&circuit, &and_ops, &shares, AuxMode::Compute);
        let mut zhat_in = [false; NUM_INPUTS];
        for k in 0..NUM_INPUTS {
            zhat_in[k] = w_bits[k] ^ (masks.lam_in[k].count_ones() % 2 == 1);
        }
        let (s_rec, lam_out, z_out) = walk(&circuit, &and_ops, &masks, &zhat_in, None);
        debug_assert!(z_out, "honest execution must satisfy the circuit");
        let aux_bytes = pack_bits(&masks.aux);
        let mut coms = Vec::with_capacity(NUM_PARTIES);
        for p in 0..NUM_PARTIES {
            let aux = (p == AUX_PARTY).then_some(aux_bytes.as_slice());
            coms.push(commit_state(j, p, &seeds[p], aux));
        }
        let msgs: Vec<Vec<u8>> = (0..NUM_PARTIES)
            .map(|p| party_msgs(p, &s_rec, lam_out, num_ands))
            .collect();
        let mut masked_inputs = [0u8; 8];
        masked_inputs.copy_from_slice(&pack_bits(&zhat_in)[..8]);
        let h_j = {
            let mut h = Hasher::new();
            for c in &coms {
                h.update(c);
            }
            *h.finalize().as_bytes()
        };
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|v| v.as_slice()).collect();
        let hp = hprime(j, &masked_inputs, &msg_refs);
        records.push(ExecRecord { seeds, coms, msgs, masked_inputs, aux_bits: masks.aux });
        hs.push(h_j);
        hps.push(hp);
    }
    let h_star = hstar(nonce, epoch, &c_fast, &hs, &hps);
    let ps = sealed_parties(&h_star);
    let mut rounds = Vec::with_capacity(NUM_EXECUTIONS);
    for (j, rec) in records.iter().enumerate() {
        let p = ps[j];
        let order = opened_order(p);
        let seeds: Vec<[u8; SEED_BYTES]> = order.iter().map(|i| rec.seeds[*i]).collect();
        let sealed_com = rec.coms[p];
        let msgs = rec.msgs[p].clone();
        let aux = if p == AUX_PARTY {
            Vec::new()
        } else {
            pack_bits(&rec.aux_bits)
        };
        rounds.push(RoundProof { seeds, sealed_com, masked_inputs: rec.masked_inputs, msgs, aux });
    }
    let proof = Proof { c_fast, h_star, rounds };
    debug_assert!(verify_proof(&proof, epoch, nonce), "self-check failed");
    let _ = &all;
    proof
}

pub fn verify_proof(proof: &Proof, epoch: u64, nonce: u64) -> bool {
    let circuit = circuit::build_preimage(&proof.c_fast);
    let and_ops = circuit::and_gate_indices(&circuit);
    let num_ands = circuit.num_ands;
    if proof.rounds.len() != NUM_EXECUTIONS {
        return false;
    }
    let ml = msg_len_bytes(num_ands);
    let ps = sealed_parties(&proof.h_star);
    let mut hs = Vec::with_capacity(NUM_EXECUTIONS);
    let mut hps = Vec::with_capacity(NUM_EXECUTIONS);
    for (j, rp) in proof.rounds.iter().enumerate() {
        let p = ps[j];
        if rp.seeds.len() != NUM_PARTIES - 1 || rp.msgs.len() != ml {
            return false;
        }
        if p >= NUM_PARTIES {
            return false;
        }
        let order = opened_order(p);
        let mut tapes: Vec<Option<Vec<u8>>> = (0..NUM_PARTIES).map(|_| None).collect();
        for (k, i) in order.iter().enumerate() {
            tapes[*i] = Some(party_tape(&rp.seeds[k], j, *i, num_ands));
        }
        let mut include = [false; NUM_PARTIES];
        for i in &order {
            include[*i] = true;
        }
        let shares = collect_shares(&tapes, num_ands, &include);
        let aux_len = num_ands.div_ceil(8);
        let given_aux: Vec<bool>;
        let mode = if p == AUX_PARTY {
            if !rp.aux.is_empty() {
                return false;
            }
            AuxMode::Hidden
        } else {
            if rp.aux.len() != aux_len {
                return false;
            }
            given_aux = (0..num_ands).map(|g| bit(&rp.aux, g)).collect();
            AuxMode::Given(&given_aux)
        };
        let masks = build_masks(&circuit, &and_ops, &shares, mode);
        let mut zhat_in = [false; NUM_INPUTS];
        for k in 0..NUM_INPUTS {
            zhat_in[k] = bit(&rp.masked_inputs, k);
        }
        let (s_part, lam_out, z_out) = walk(&circuit, &and_ops, &masks, &zhat_in, Some(&rp.msgs));
        if !z_out {
            return false;
        }
        let aux_bytes = pack_bits(&masks.aux);
        let mut coms = Vec::with_capacity(NUM_PARTIES);
        for i in 0..NUM_PARTIES {
            if i == p {
                coms.push(rp.sealed_com);
                continue;
            }
            let k = order.iter().position(|x| *x == i).expect("opened party seed");
            let aux = (i == AUX_PARTY && p != AUX_PARTY).then_some(aux_bytes.as_slice());
            coms.push(commit_state(j, i, &rp.seeds[k], aux));
        }
        let h_j = {
            let mut h = Hasher::new();
            for c in &coms {
                h.update(c);
            }
            *h.finalize().as_bytes()
        };
        let mut msgs_all = Vec::with_capacity(NUM_PARTIES);
        for i in 0..NUM_PARTIES {
            if i == p {
                msgs_all.push(rp.msgs.clone());
            } else {
                msgs_all.push(party_msgs(i, &s_part, lam_out, num_ands));
            }
        }
        let msg_refs: Vec<&[u8]> = msgs_all.iter().map(|v| v.as_slice()).collect();
        let hp = hprime(j, &rp.masked_inputs, &msg_refs);
        hs.push(h_j);
        hps.push(hp);
    }
    hstar(nonce, epoch, &proof.c_fast, &hs, &hps) == proof.h_star
}

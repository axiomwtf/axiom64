use axiom64::circuit;

fn eval_hash(key: u64, y: &[u8; 32]) -> bool {
    let c = circuit::build_preimage(y);
    let mut inputs = [false; 64];
    for (k, i) in inputs.iter_mut().enumerate() {
        *i = (key >> k) & 1 == 1;
    }
    circuit::eval_scalar(&c, &inputs)
}

#[test]
fn circuit_matches_blake3_crate() {
    for key in [0u64, 1, 0xDEADBEEFCAFEBABE, u64::MAX, 0x1234_5678_9ABC_DEF0] {
        let mut h = blake3::Hasher::new();
        h.update(b"axiom64.key");
        h.update(&key.to_le_bytes());
        let y = *h.finalize().as_bytes();
        assert!(eval_hash(key, &y), "circuit must accept the true preimage for key {key:#x}");
    }
}

#[test]
fn circuit_rejects_wrong_statement() {
    let key = 42u64;
    let mut h = blake3::Hasher::new();
    h.update(b"axiom64.key");
    h.update(&key.to_le_bytes());
    let mut y = *h.finalize().as_bytes();
    y[0] ^= 1;
    assert!(!eval_hash(key, &y));
}

use axiom64::{Proof, RoundProof};

#[test]
fn prove_verify_roundtrip_and_tamper() {
    let (key, pub_) = axiom64::keygen().expect("keygen");
    let epoch = 0u64;
    let nonce = 0x1234_5678_9ABC_DEF0;
    let proof = axiom64::prove(key, epoch, nonce);
    let wire = axiom64::proof_to_bytes(&proof);
    let parsed = axiom64::proof_from_bytes(&wire).expect("parse");
    assert!(axiom64::verify(&pub_, epoch, nonce, &proof), "honest proof must verify");
    assert!(axiom64::verify(&pub_, epoch, nonce, &parsed), "parsed proof must verify");
    assert!(!axiom64::verify(&pub_, epoch, nonce + 1, &proof), "wrong nonce must fail");
    assert!(!axiom64::verify(&pub_, epoch + 1, nonce, &proof), "wrong epoch must fail");

    let (other_key, other_pub) = axiom64::keygen().expect("keygen");
    let bad_key_proof = axiom64::prove(other_key, epoch, nonce);
    assert!(!axiom64::verify(&pub_, epoch, nonce, &bad_key_proof), "wrong key must fail");
    let _ = other_pub;

    let mut bad = parsed.clone();
    if !bad.rounds[0].msgs.is_empty() {
        bad.rounds[0].msgs[0] ^= 1;
    } else {
        bad.h_star[0] ^= 1;
    }
    assert!(!axiom64::verify(&pub_, epoch, nonce, &bad), "tampered msgs must fail");

    let mut bad_c = parsed.clone();
    bad_c.c_fast[0] ^= 1;
    assert!(!axiom64::verify(&pub_, epoch, nonce, &bad_c), "tampered c_fast must fail");
}

#[test]
fn epoch_ratchet_enrollment() {
    let (key, _) = axiom64::keygen().expect("keygen");
    let epoch = 3u64;
    let c3 = axiom64::commitment(key, epoch).expect("commitment");
    let nonce = 42u64;
    let proof = axiom64::prove(key, epoch, nonce);
    assert!(axiom64::verify(&c3, epoch, nonce, &proof), "proof must verify against C_3");
    let (_, c0) = axiom64::keygen().expect("keygen");
    assert!(!axiom64::verify(&c0, epoch, nonce, &proof), "C_0 must not verify a C_3 proof");
}

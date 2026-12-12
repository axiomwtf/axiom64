use axiom64::{auth_payload_parse, auth_payload_bytes, enrollment_bytes, enrollment_commitment,
    proof_from_bytes, proof_to_bytes};

#[test]
fn enrollment_roundtrip() {
    let (key, c0) = axiom64::keygen().expect("keygen");
    let bytes = enrollment_bytes(&c0);
    assert_eq!(bytes.len(), 32);
    let parsed = enrollment_commitment(&bytes).expect("parse");
    assert_eq!(parsed, c0);
    let _ = key;
    assert!(enrollment_commitment(&bytes[..31]).is_none());
    assert!(enrollment_commitment(&[0u8; 33]).is_none());
}

#[test]
fn proof_wire_roundtrip() {
    let key = 0xA5A5_5A5A_1234_5678u64;
    let epoch = 2u64;
    let nonce = 99u64;
    let proof = axiom64::prove(key, epoch, nonce);
    let bytes = proof_to_bytes(&proof);
    let parsed = proof_from_bytes(&bytes).expect("parse");
    assert_eq!(parsed, proof);
    assert!(proof_from_bytes(&bytes[..bytes.len() - 1]).is_none());
    assert!(proof_from_bytes(&bytes[..40]).is_none());
}

#[test]
fn auth_payload_roundtrip() {
    let key = 0xDEAD_BEEF_FEED_FACEu64;
    let epoch = 5u64;
    let nonce = 0x1111_2222_3333_4444u64;
    let proof = axiom64::prove(key, epoch, nonce);
    let payload = auth_payload_bytes(&proof, nonce, epoch);
    let (p2, n2, e2) = auth_payload_parse(&payload).expect("parse");
    assert_eq!((n2, e2), (nonce, epoch));
    assert_eq!(p2, proof);
    assert!(auth_payload_parse(&payload[..48]).is_none());
    let mut flipped = payload.clone();
    flipped[0] ^= 1;
    let (p3, _, _) = auth_payload_parse(&flipped).expect("parse");
    assert_ne!(p3.c_fast, proof.c_fast);
}

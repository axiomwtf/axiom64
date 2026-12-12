use std::io::Cursor;

#[test]
fn keygen_fuzzy_tolerates_scattered_noise() {
    let mut base = [0u8; 512];
    for (i, b) in base.iter_mut().enumerate() {
        *b = ((i * 7 + 13) & 0xFF) as u8;
    }
    for byte in base.iter_mut() {
        *byte = 0b0001_1111;
    }
    let mut noisy = base;
    for lane in 0..32 {
        let idx = lane * 16;
        noisy[idx] ^= 0b0000_0001;
    }
    let (k1, _) = axiom64::keygen_fuzzy(Cursor::new(base.to_vec())).expect("keygen base");
    let (k2, _) = axiom64::keygen_fuzzy(Cursor::new(noisy.to_vec())).expect("keygen noisy");
    assert_eq!(k1, k2, "32 scattered noise bits must not change the key");
}

#[test]
fn keygen_fuzzy_differs_on_real_difference() {
    let a = vec![0x00u8; 512];
    let b = vec![0xFFu8; 512];
    let (ka, _) = axiom64::keygen_fuzzy(Cursor::new(a)).expect("keygen a");
    let (kb, _) = axiom64::keygen_fuzzy(Cursor::new(b)).expect("keygen b");
    assert_ne!(ka, kb);
}

#[test]
fn short_source_rejected() {
    let short = vec![1u8; 100];
    assert!(axiom64::keygen_fuzzy(Cursor::new(short)).is_err());
}

#[test]
fn keygen_deterministic_commitment() {
    let key = 0x0102_0304_0506_0708u64;
    let c = axiom64::commitment(key, 0).expect("commitment");
    let c2 = axiom64::commitment(key, 0).expect("commitment");
    assert_eq!(c, c2);
    let c1 = axiom64::commitment(key, 1).expect("commitment");
    assert_ne!(c, c1);
}

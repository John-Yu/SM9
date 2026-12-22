use sm9::*;

#[test]
fn test_key_encapsulation() {
    let mpk = MasterPublicKey::read_pem_file("master_public_key.pem").unwrap();
    let upk = UserPrivateKey::read_pem_file("bob_private_key.pem").unwrap();

    for klen in [16, 32, 64] {
        let (ek, ss1) = mpk.encapsulate(b"Bob", klen).unwrap();
        let ss2 = upk.decapsulate(b"Bob", &ek, klen).unwrap();
        assert_eq!(ss1.as_bytes(), ss2.as_bytes());
        assert_eq!(ss1.len(), klen);
    }
}

#[test]
fn decapsulate_rejects_wrong_identity() {
    let mpk = MasterPublicKey::read_pem_file("master_public_key.pem").unwrap();
    let upk = UserPrivateKey::read_pem_file("bob_private_key.pem").unwrap();

    let (ek, ss1) = mpk.encapsulate(b"Bob", 32).unwrap();
    let ss2 = upk.decapsulate(b"Alice", &ek, 32).unwrap();
    assert_ne!(ss1.as_bytes(), ss2.as_bytes());
}

#[test]
fn reject_invalid_encapsulation_inputs() {
    let mpk = MasterPublicKey::read_pem_file("master_public_key.pem").unwrap();
    let upk = UserPrivateKey::read_pem_file("bob_private_key.pem").unwrap();

    assert!(matches!(
        mpk.encapsulate(b"Bob", 0),
        Err(Error::InvalidLength)
    ));
    assert!(matches!(
        EncapsulatedKey::from_slice(&[0u8; 64]),
        Err(Error::InvalidKey)
    ));

    let (ek, _) = mpk.encapsulate(b"Bob", 32).unwrap();
    assert!(matches!(
        upk.decapsulate(b"Bob", &ek, 0),
        Err(Error::InvalidLength)
    ));
}

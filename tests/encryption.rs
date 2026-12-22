use sm9::*;

#[test]
fn test_encrypt_decrypt() {
    // SM9 identity-based cryptographic algorithms
    // Part 5: Parameter definition
    // Annex D: Example of public key encryption
    let mpk = MasterPublicKey::load_pem_file("master_public_key.pem").unwrap();
    let sk = UserPrivateKey::load_pem_file("bob_private_key.pem").unwrap();
    let usr_id = b"Bob";
    let txt = b"Chinese IBE standard";

    let ciphertext = mpk.encrypt(usr_id, txt).unwrap();
    assert_eq!(ciphertext.len(), 64 + 32 + txt.len());

    let msg = sk.decrypt(usr_id, &ciphertext).unwrap();
    assert_eq!(msg.as_slice(), txt);
}

#[test]
fn test_encrypt_decrypt2() {
    let master_public_key = std::fs::read_to_string("master_public_key.pem").unwrap();
    let bob_private_key = std::fs::read_to_string("bob_private_key.pem").unwrap();
    let mpk = MasterPublicKey::parse_pem(&master_public_key).unwrap();
    let sk = UserPrivateKey::parse_pem(&bob_private_key).unwrap();

    let usr_id = b"Bob";
    let txt = b"Chinese IBE standard";
    let ciphertext = mpk.encrypt(usr_id, txt).unwrap();
    let msg = sk.decrypt(usr_id, &ciphertext).unwrap();
    assert_eq!(msg.as_slice(), txt);
}

#[test]
fn decrypt_rejects_wrong_identity() {
    let mpk = MasterPublicKey::load_pem_file("master_public_key.pem").unwrap();
    let sk = UserPrivateKey::load_pem_file("bob_private_key.pem").unwrap();
    let ciphertext = mpk.encrypt(b"Bob", b"secret").unwrap();
    assert!(matches!(
        sk.decrypt(b"Alice", &ciphertext),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn decrypt_rejects_tampered_ciphertext() {
    let mpk = MasterPublicKey::load_pem_file("master_public_key.pem").unwrap();
    let sk = UserPrivateKey::load_pem_file("bob_private_key.pem").unwrap();
    let mut ciphertext = mpk.encrypt(b"Bob", b"secret").unwrap();
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 1;
    assert!(matches!(
        sk.decrypt(b"Bob", &ciphertext),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn decrypt_rejects_malformed_ciphertext() {
    let sk = UserPrivateKey::load_pem_file("bob_private_key.pem").unwrap();
    assert!(matches!(
        sk.decrypt(b"Bob", &[0u8; 95]),
        Err(Error::InvalidCiphertext)
    ));
    // A 64-byte C1 that is not a valid curve point.
    assert!(matches!(
        sk.decrypt(b"Bob", &[0u8; 96]),
        Err(Error::InvalidCiphertext)
    ));
}

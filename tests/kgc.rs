use hex_literal::hex;
use sm9::*;
use std::fs;

// SM9 identity-based cryptographic algorithms
// Part 5: Parameter definition
// Annex C: example of key encapsulation mechanism
const MASTER_ENCRYPTION_KEY: [u8; 32] =
    hex!("0001EDEE 3778F441 F8DEA3D9 FA0ACC4E 07EE36C9 3F9A0861 8AF4AD85 CEDE1C22");
// Annex A: example of digital signature algorithm
const MASTER_SIGNATURE_KEY: [u8; 32] =
    hex!("000130E7 8459D785 45CB54C5 87E02CF4 80CE0B66 340F319F 348A1D5B 1F2DC5F4");
// Annex B: example of key exchange protocol
const MASTER_EXCHANGE_KEY: [u8; 32] =
    hex!("0002E65B 0762D042 F51F0D23 542B13ED 8CFA2E9A 0E720636 1E013A28 3905E31F");

#[test]
fn derive_encryption_keys() {
    let master = MasterPrivateKey::from_bytes(&MASTER_ENCRYPTION_KEY).unwrap();
    assert_eq!(master.to_bytes().as_ref(), &MASTER_ENCRYPTION_KEY);

    let mpk = master.master_public_key().unwrap();
    let fixture = MasterPublicKey::load_pem_file("master_public_key.pem").unwrap();
    assert_eq!(mpk, fixture);

    let bob = master.user_private_key(b"Bob").unwrap();
    let fixture = UserPrivateKey::load_pem_file("bob_private_key.pem").unwrap();
    assert_eq!(bob, fixture);

    let alice = master.user_private_key(b"Alice").unwrap();
    let fixture = UserPrivateKey::load_pem_file("alice_private_key.pem").unwrap();
    assert_eq!(alice, fixture);
}

#[test]
fn derive_signature_keys() {
    let master = MasterPrivateKey::from_bytes(&MASTER_SIGNATURE_KEY).unwrap();
    assert_eq!(master.to_bytes().as_ref(), &MASTER_SIGNATURE_KEY);

    let mpk = master.master_signature_public_key().unwrap();
    let fixture =
        MasterSignaturePublicKey::load_pem_file("master_signature_public_key.pem").unwrap();
    assert_eq!(mpk, fixture);

    let alice = master.user_signature_private_key(b"Alice").unwrap();
    let fixture =
        UserSignaturePrivateKey::load_pem_file("alice_signature_private_key.pem").unwrap();
    assert_eq!(alice, fixture);
}

#[test]
fn derive_exchange_keys() {
    let master = MasterPrivateKey::from_bytes(&MASTER_EXCHANGE_KEY).unwrap();
    assert_eq!(master.to_bytes().as_ref(), &MASTER_EXCHANGE_KEY);

    let mpk = master.master_public_key().unwrap();
    let fixture = MasterPublicKey::load_pem_file("master_exchange_public_key.pem").unwrap();
    assert_eq!(mpk, fixture);

    let alice = master.user_private_key(b"Alice").unwrap();
    let fixture = UserPrivateKey::load_pem_file("alice_exchange_private_key.pem").unwrap();
    assert_eq!(alice, fixture);

    let bob = master.user_private_key(b"Bob").unwrap();
    let fixture = UserPrivateKey::load_pem_file("bob_exchange_private_key.pem").unwrap();
    assert_eq!(bob, fixture);
}

#[test]
fn pem_roundtrip() {
    let master = MasterPrivateKey::from_bytes(&MASTER_ENCRYPTION_KEY).unwrap();
    let mpk = master.master_public_key().unwrap();
    let user = master.user_private_key(b"Bob").unwrap();

    let pem = mpk.to_pem().unwrap();
    assert_eq!(MasterPublicKey::parse_pem(&pem).unwrap(), mpk);
    assert_eq!(
        UserPrivateKey::parse_pem(&user.to_pem().unwrap()).unwrap(),
        user
    );

    let path = std::env::temp_dir().join(format!("sm9-test-{}.pem", std::process::id()));
    mpk.save_pem_file(&path).unwrap();
    assert_eq!(MasterPublicKey::load_pem_file(&path).unwrap(), mpk);
    let _ = fs::remove_file(&path);

    assert!(matches!(
        MasterPrivateKey::parse_pem(&pem),
        Err(Error::InvalidKey)
    ));
}

#[test]
fn reject_invalid_keys() {
    assert!(matches!(
        MasterPrivateKey::from_bytes(&[0u8; 32]),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        MasterPrivateKey::from_bytes(&[1u8; 31]),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        MasterPublicKey::from_bytes(&[0u8; 33]),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        UserPrivateKey::from_bytes(&[0u8; 65]),
        Err(Error::InvalidKey)
    ));
}

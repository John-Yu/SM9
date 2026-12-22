use hex_literal::hex;
use signature::{Signer, Verifier};
use sm9::*;

#[test]
// test data follow "SM9 identity-based cryptographic algorithms"
// Part 5: Parameter definition
// Annex A: Example of digital signature algorithm
fn test_verify_vector() {
    let m = b"Chinese IBS standard";
    let user_id = b"Alice";
    let sig_hex = hex!(
        "823C4B21 E4BD2DFE 1ED92C60 6653E996 66856315 2FC33F55 D7BFBB9B D9705ADB" // h
        "04 73BF9692 3CE58B6A D0E13E96 43A406D8 EB98417C 50EF1B29 CEF9ADB4 8B6D598C 856712F1 C2E0968A B7769F42 A99586AE D139D5B8 B3E15891 827CC2AC ED9BAA05" // s
    );
    let sig = Signature::try_from_slice(&sig_hex[..]).unwrap();
    let mpk = MasterSignaturePublicKey::load_pem_file("master_signature_public_key.pem").unwrap();

    assert!(mpk.verify(user_id, m, &sig));
    assert!(!mpk.verify(b"Bob", m, &sig));
    assert!(!mpk.verify(user_id, b"tampered message", &sig));
}

#[test]
fn test_signature_verify() {
    let m = b"Chinese IBS standard";
    let user_id = b"Alice";
    let mpk = MasterSignaturePublicKey::load_pem_file("master_signature_public_key.pem").unwrap();
    let sk = UserSignaturePrivateKey::load_pem_file("alice_signature_private_key.pem").unwrap();

    let sig = sk.sign(&mpk, m).unwrap();
    assert!(mpk.verify(user_id, m, &sig));

    // Serialize and parse back.
    let sig2 = Signature::try_from_slice(&sig.to_bytes()).unwrap();
    assert_eq!(sig, sig2);
    assert_eq!(sig.h().len(), 32);
    assert_eq!(sig.s().len(), 65);
}

#[test]
fn test_signing_and_verifying_keys() {
    let m = b"Chinese IBS standard";
    let mpk = MasterSignaturePublicKey::load_pem_file("master_signature_public_key.pem").unwrap();
    let sk = UserSignaturePrivateKey::load_pem_file("alice_signature_private_key.pem").unwrap();

    let signing_key = SigningKey::new(&sk, &mpk);
    let verifying_key = VerifyingKey::new(b"Alice", &mpk).unwrap();

    let sig = signing_key.sign(m).unwrap();
    assert!(verifying_key.verify(m, &sig));
    assert!(<VerifyingKey as Verifier<Signature>>::verify(&verifying_key, m, &sig).is_ok());
    assert!(<VerifyingKey as Verifier<Signature>>::verify(&verifying_key, b"other", &sig).is_err());

    let sig2 = signing_key.try_sign(m).unwrap();
    assert!(verifying_key.verify(m, &sig2));
    assert!(matches!(
        VerifyingKey::new(b"", &mpk),
        Err(Error::InvalidUserId)
    ));
}

#[test]
fn reject_malformed_signatures() {
    assert!(matches!(
        Signature::try_from_slice(&[0u8; 96]),
        Err(Error::InvalidSignature)
    ));
    assert!(matches!(
        Signature::try_new(&[0u8; 32], &[0u8; 65]),
        Err(Error::InvalidSignature)
    ));

    // A signature with a valid length but S not on the curve is rejected at parse time.
    let mut bytes = [0u8; 97];
    bytes[32] = 4;
    assert!(matches!(
        Signature::try_from_slice(&bytes),
        Err(Error::InvalidSignature)
    ));

    // A tampered h fails verification.
    let mpk = MasterSignaturePublicKey::load_pem_file("master_signature_public_key.pem").unwrap();
    let sk = UserSignaturePrivateKey::load_pem_file("alice_signature_private_key.pem").unwrap();
    let mut bytes = sk.sign(&mpk, b"m").unwrap().to_bytes();
    bytes[0] ^= 1;
    let tampered = Signature::try_from_slice(&bytes).unwrap();
    assert!(!mpk.verify(b"Alice", b"m", &tampered));
}

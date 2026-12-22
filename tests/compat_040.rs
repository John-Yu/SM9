//! Compile and behaviour checks for the deprecated 0.4 API wrappers.
#![allow(deprecated)]

use hex_literal::hex;
use sm9::*;
use std::fs;
use std::path::PathBuf;
use zeroize::Zeroize;

const MASTER_ENCRYPTION_KEY: [u8; 32] =
    hex!("0001EDEE 3778F441 F8DEA3D9 FA0ACC4E 07EE36C9 3F9A0861 8AF4AD85 CEDE1C22");
const MASTER_SIGNATURE_KEY: [u8; 32] =
    hex!("000130E7 8459D785 45CB54C5 87E02CF4 80CE0B66 340F319F 348A1D5B 1F2DC5F4");

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sm9-compat-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct LegacyCustomKey;

#[allow(deprecated)]
impl EncodeKey for LegacyCustomKey {
    fn to_key_der(&self) -> sec1::der::Result<sec1::der::Document> {
        unimplemented!()
    }

    fn read_pem_file(_path: impl AsRef<std::path::Path>) -> sec1::der::Result<Self> {
        unimplemented!()
    }

    fn from_pem(_pem: &str) -> sec1::der::Result<Self> {
        unimplemented!()
    }
}

#[test]
fn legacy_sm9_encryption_api() {
    let ciphertext = Sm9::encrypt("master_public_key.pem", b"Bob", b"hello");
    assert_eq!(
        Sm9::decrypt("bob_private_key.pem", b"Bob", ciphertext.clone()).unwrap(),
        b"hello"
    );
    assert!(Sm9::decrypt("bob_private_key.pem", b"Alice", ciphertext).is_none());

    let pk_pem = fs::read_to_string("master_public_key.pem").unwrap();
    let sk_pem = fs::read_to_string("bob_private_key.pem").unwrap();
    let ciphertext = Sm9::encrypt2(&pk_pem, b"Bob", b"hello");
    assert_eq!(
        Sm9::decrypt2(&sk_pem, b"Bob", ciphertext).unwrap(),
        b"hello"
    );
}

#[test]
fn legacy_sm9_signature_api() {
    let sig = Sm9::sign(
        "master_signature_public_key.pem",
        "alice_signature_private_key.pem",
        b"message",
    );
    assert!(Sm9::verify(
        "master_signature_public_key.pem",
        b"Alice",
        b"message",
        &sig
    ));

    let mpk_pem = fs::read_to_string("master_signature_public_key.pem").unwrap();
    let sk_pem = fs::read_to_string("alice_signature_private_key.pem").unwrap();
    let sig2 = Sm9::sign2(&mpk_pem, &sk_pem, b"message");
    assert!(Sm9::verify2(&mpk_pem, b"Alice", b"message", &sig2));

    // Old Signature helper methods and conversions.
    let bytes = sig.to_bytes();
    assert_eq!(Signature::from_slice(&bytes).unwrap(), sig);
    assert_eq!(Signature::from_bytes(&bytes).unwrap(), sig);
    assert_eq!(Signature::new(sig.h_as_ref(), sig.s_as_ref()).unwrap(), sig);
    assert_eq!(Signature::try_from(&bytes[..]).unwrap(), sig);
    assert_eq!(Signature::default().h_as_ref().len(), 32);
    assert_eq!(Signature::default().s_as_ref().len(), 65);
}

#[test]
fn legacy_signature_parsing_is_length_only() {
    let raw = [0u8; Signature::BYTE_SIZE];
    assert!(Signature::new(&raw[..32], &raw[32..]).is_some());
    assert!(Signature::from_bytes(&raw).is_some());
    assert!(Signature::from_slice(&raw).is_ok());
    assert!(Signature::try_from(raw).is_ok());
    assert!(Signature::try_from(&raw[..]).is_ok());
    assert!(Signature::from_slice(&raw[..96]).is_err());

    // The new API validates the point encoding.
    assert!(matches!(
        Signature::try_from_slice(&raw),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn legacy_sm9_key_generation_api() {
    let dir = temp_dir("kgc");
    let enc_priv = dir.join("enc_master_private_key.pem");
    let enc_pub = dir.join("enc_master_public_key.pem");
    let bob_priv = dir.join("bob_private_key.pem");

    Sm9::generate_master_private_key_to_pem(
        &Fn::from_slice(&MASTER_ENCRYPTION_KEY).unwrap(),
        &enc_priv,
    );
    Sm9::generate_master_public_key_to_pem(&enc_priv, &enc_pub);
    Sm9::generate_user_private_key_to_pem(&enc_priv, b"Bob", &bob_priv);

    assert_eq!(
        MasterPrivateKey::read_pem_file(&enc_priv)
            .unwrap()
            .to_bytes()
            .as_ref(),
        &MASTER_ENCRYPTION_KEY
    );
    assert_eq!(
        MasterPublicKey::read_pem_file(&enc_pub).unwrap(),
        MasterPublicKey::read_pem_file("master_public_key.pem").unwrap()
    );
    assert!(fs::read_to_string(&enc_priv).unwrap().contains("\r\n"));
    assert!(fs::read_to_string(&enc_pub).unwrap().contains("\r\n"));
    assert_eq!(
        UserPrivateKey::read_pem_file(&bob_priv).unwrap(),
        UserPrivateKey::read_pem_file("bob_private_key.pem").unwrap()
    );

    let sig_priv = dir.join("sig_master_private_key.pem");
    let sig_pub = dir.join("sig_master_public_key.pem");
    let alice_priv = dir.join("alice_signature_private_key.pem");
    Sm9::generate_master_private_key_to_pem(
        &Fn::from_slice(&MASTER_SIGNATURE_KEY).unwrap(),
        &sig_priv,
    );
    Sm9::generate_master_signature_public_key_to_pem(&sig_priv, &sig_pub);
    Sm9::generate_user_signature_private_key_to_pem(&sig_priv, b"Alice", &alice_priv);
    assert_eq!(
        MasterSignaturePublicKey::read_pem_file(&sig_pub).unwrap(),
        MasterSignaturePublicKey::read_pem_file("master_signature_public_key.pem").unwrap()
    );
    assert_eq!(
        UserSignaturePrivateKey::read_pem_file(&alice_priv).unwrap(),
        UserSignaturePrivateKey::read_pem_file("alice_signature_private_key.pem").unwrap()
    );

    let rand_priv = dir.join("random_master_private_key.pem");
    Sm9::generate_random_master_private_key_to_pem(&rand_priv);
    assert!(MasterPrivateKey::read_pem_file(&rand_priv).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_encode_key_and_pem_label() {
    let mpk: MasterPublicKey = MasterPublicKey::read_pem_file("master_public_key.pem").unwrap();
    assert!(mpk.to_key_der().is_ok());
    let pem = mpk.to_pem().unwrap();
    let parsed: sec1::der::Result<MasterPublicKey> = MasterPublicKey::from_pem(&pem);
    assert_eq!(parsed.unwrap(), mpk);

    let dir = temp_dir("encode");
    let path = dir.join("master_public_key.pem");
    mpk.write_pem_file(
        &path,
        "SM9 MASTER PUBLIC KEY",
        sec1::der::pem::LineEnding::CRLF,
    )
    .unwrap();
    let loaded: sec1::der::Result<MasterPublicKey> = MasterPublicKey::read_pem_file(&path);
    assert_eq!(loaded.unwrap(), mpk);
    let _ = fs::remove_dir_all(&dir);

    fn assert_pem_label<T: sec1::der::pem::PemLabel>() {}
    assert_pem_label::<MasterPublicKey>();
}

#[test]
fn legacy_key_type_traits_and_encode_key_impl() {
    fn assert_key_traits<
        T: Clone
            + std::fmt::Debug
            + Default
            + Eq
            + PartialEq
            + zeroize::Zeroize
            + zeroize::ZeroizeOnDrop,
    >() {
    }
    assert_key_traits::<MasterPublicKey>();
    assert_key_traits::<UserPrivateKey>();

    fn assert_encode_key<T: EncodeKey>() {}
    assert_encode_key::<LegacyCustomKey>();

    let default_pk = MasterPublicKey::default();
    let doc = default_pk.to_key_der().unwrap();
    let pem = doc
        .to_pem(
            <MasterPublicKey as sec1::der::pem::PemLabel>::PEM_LABEL,
            sec1::der::pem::LineEnding::LF,
        )
        .unwrap();
    // The 0.4 methods accept any DER key payload; the typed API validates it.
    assert_eq!(MasterPublicKey::from_pem(&pem).unwrap(), default_pk);
    assert!(matches!(
        MasterPublicKey::parse_pem(&pem),
        Err(Error::InvalidKey)
    ));

    let mut default_sk = UserPrivateKey::default();
    default_sk.zeroize();
}

#[test]
fn legacy_key_exchange_api() {
    let mpk = MasterPublicKey::read_pem_file("master_exchange_public_key.pem").unwrap();
    let alice_id = b"Alice";
    let alice_key = UserPrivateKey::read_pem_file("alice_exchange_private_key.pem").unwrap();
    let bob_id = b"Bob";
    let bob_key = UserPrivateKey::read_pem_file("bob_exchange_private_key.pem").unwrap();

    let _: fn(
        &[u8],
        &UserPrivateKey,
        &MasterPublicKey,
        bool,
    ) -> Result<KeyExchanger, sm9::exchanging::Error> = KeyExchanger::new;
    let mut initiator = KeyExchanger::new(alice_id, &alice_key, &mpk, true).unwrap();
    let mut responder = KeyExchanger::new(bob_id, &bob_key, &mpk, false).unwrap();

    let ra: EphemeralSecret = initiator.generate_ephemeral_secret(bob_id).unwrap();
    let rb: EphemeralSecret = responder.generate_ephemeral_secret(alice_id).unwrap();
    let ra_received = EphemeralSecret::from_slice(ra.as_slice());
    let rb_received = EphemeralSecret::from_slice(rb.as_slice());

    let ska: sm9::exchanging::SharedSecret =
        initiator.generate_shared_secret(&rb_received).unwrap();
    let skb: sm9::exchanging::SharedSecret =
        responder.generate_shared_secret(&ra_received).unwrap();
    assert_eq!(ska, skb);

    let sb = responder.generate_comfirmable_secret().unwrap();
    let sb_received = ComfirmableSecret::from_slice(sb.as_slice());
    assert!(initiator.comfirm(&sb_received).unwrap());

    let sa = initiator.generate_comfirmable_secret().unwrap();
    let sa_received = ComfirmableSecret::from_slice(sa.as_slice());
    assert!(responder.comfirm(&sa_received).unwrap());
}

#[test]
fn legacy_exchanging_secret_types() {
    use generic_array::{
        GenericArray,
        typenum::{U16, U64},
    };

    let raw16 = [0x11u8; 16];
    let shared: sm9::exchanging::SharedSecret = sm9::exchanging::Secret::from_slice(&raw16);
    assert_eq!(shared.as_slice(), &raw16);
    let from_new = sm9::exchanging::SharedSecret::new(*GenericArray::<u8, U16>::from_slice(&raw16));
    assert_eq!(shared, from_new);
    assert_eq!(
        sm9::exchanging::SharedSecret::default().as_slice(),
        &[0u8; 16]
    );

    let ephemeral: sm9::exchanging::EphemeralSecret =
        sm9::exchanging::Secret::new(GenericArray::<u8, U64>::default());
    assert_eq!(ephemeral.as_slice().len(), 64);
    let confirm: sm9::exchanging::ComfirmableSecret = sm9::exchanging::Secret::default();
    assert_eq!(confirm.as_slice().len(), 32);
    let _: sm9::exchanging::ComfirmableSecret = sm9::exchanging::Secret::from_slice(&[0u8; 32]);

    let err: sm9::exchanging::Error = sm9::exchanging::Error;
    assert_eq!(err.to_string(), "error key exchanging!");
    assert_eq!(err, sm9::exchanging::Error);
}

#[test]
fn legacy_encapsulation_traits() {
    let sender = MasterPublicKey::read_pem_file("master_public_key.pem").unwrap();
    let recipient = UserPrivateKey::read_pem_file("bob_private_key.pem").unwrap();

    let mut pk_recip: <Sm9EncappedKey as EncappedKey>::RecipientPublicKey = [0u8; 128].into();
    pk_recip[..3].copy_from_slice(b"Bob");

    let mut rng = rand::rng();
    let (ek, ss1): (Sm9EncappedKey, _) = sender.try_encap(&mut rng, &pk_recip).unwrap();
    let ss2 = recipient.try_decap(&ek).unwrap();
    assert_eq!(ss1.as_bytes(), ss2.as_bytes());
}

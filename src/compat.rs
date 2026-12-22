//! Deprecated compatibility wrappers for the 0.4 API.

use std::path::Path;

use crate::{
    EncodeKey, Fn, MasterPrivateKey, MasterPublicKey, MasterSignaturePublicKey, Signature,
    UserPrivateKey, UserSignaturePrivateKey,
};

/// Deprecated 0.4 static API.
///
/// This type keeps the 0.4 file-path and PEM-string helpers available as thin
/// wrappers around the typed key API. New code should use the methods on the key
/// types directly; see the README migration table.
#[deprecated(note = "use the typed key API instead; see the README migration table")]
pub struct Sm9;

#[allow(deprecated)]
impl Sm9 {
    /// Deprecated 0.4 helper; writes a master private key PEM file.
    pub fn generate_master_private_key_to_pem(ke: &Fn, path: impl AsRef<Path>) {
        let key = MasterPrivateKey::from_bytes(&ke.to_slice()).expect("invalid master private key");
        key.write_pem_file(path)
            .expect("write master private key error");
    }

    /// Deprecated 0.4 helper; writes a random master private key PEM file.
    pub fn generate_random_master_private_key_to_pem(path: impl AsRef<Path>) {
        MasterPrivateKey::generate()
            .write_pem_file(path)
            .expect("write master private key error");
    }

    /// Deprecated 0.4 helper; derives and writes the master encryption public key.
    pub fn generate_master_public_key_to_pem(
        master_private_key_file: impl AsRef<Path>,
        master_public_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::read_pem_file(master_private_key_file)
            .expect("read master_private_key_file error");
        key.master_public_key()
            .expect("derive master public key error")
            .write_pem_file(master_public_key_file)
            .expect("write master_public_key_file error");
    }

    /// Deprecated 0.4 helper; derives and writes a user's encryption private key.
    pub fn generate_user_private_key_to_pem(
        master_private_key_file: impl AsRef<Path>,
        user_id: &[u8],
        user_private_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::read_pem_file(master_private_key_file)
            .expect("read master_private_key_file error");
        key.user_private_key(user_id)
            .expect("derive user private key error")
            .write_pem_file(user_private_key_file)
            .expect("write user_private_key_file error");
    }

    /// Deprecated 0.4 helper; derives and writes the master signature public key.
    pub fn generate_master_signature_public_key_to_pem(
        master_signature_private_key_file: impl AsRef<Path>,
        master_signature_public_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::read_pem_file(master_signature_private_key_file)
            .expect("read master_private_key_file error");
        key.master_signature_public_key()
            .expect("derive master signature public key error")
            .write_pem_file(master_signature_public_key_file)
            .expect("write master_signature_public_key_file error");
    }

    /// Deprecated 0.4 helper; derives and writes a user's signature private key.
    pub fn generate_user_signature_private_key_to_pem(
        master_signature_private_key_file: impl AsRef<Path>,
        user_id: &[u8],
        user_signature_private_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::read_pem_file(master_signature_private_key_file)
            .expect("read master_signature_private_key_file error");
        key.user_signature_private_key(user_id)
            .expect("derive user signature private key error")
            .write_pem_file(user_signature_private_key_file)
            .expect("write user_signature_private_key_file error");
    }

    /// Deprecated 0.4 helper; encrypts from a master public key PEM file.
    pub fn encrypt(master_public_key_file: impl AsRef<Path>, usr_id: &[u8], txt: &[u8]) -> Vec<u8> {
        MasterPublicKey::read_pem_file(master_public_key_file)
            .expect("read master_public_key_file error")
            .encrypt(usr_id, txt)
            .expect("encrypt error")
    }

    /// Deprecated 0.4 helper; encrypts from master public key PEM content.
    pub fn encrypt2(master_public_key_pem: &str, usr_id: &[u8], txt: &[u8]) -> Vec<u8> {
        MasterPublicKey::from_pem(master_public_key_pem)
            .expect("from_pem master_public_key_pem error")
            .encrypt(usr_id, txt)
            .expect("encrypt error")
    }

    /// Deprecated 0.4 helper; decrypts with a user private key PEM file.
    pub fn decrypt(
        user_privte_key_file: impl AsRef<Path>,
        usr_id: &[u8],
        m: Vec<u8>,
    ) -> Option<Vec<u8>> {
        UserPrivateKey::read_pem_file(user_privte_key_file)
            .expect("read user_privte_key_file error")
            .decrypt(usr_id, &m)
            .ok()
    }

    /// Deprecated 0.4 helper; decrypts with user private key PEM content.
    pub fn decrypt2(user_privte_key_pem: &str, usr_id: &[u8], m: Vec<u8>) -> Option<Vec<u8>> {
        UserPrivateKey::from_pem(user_privte_key_pem)
            .expect("from_pem user_privte_key_pem error")
            .decrypt(usr_id, &m)
            .ok()
    }

    /// Deprecated 0.4 helper; signs using PEM key files.
    pub fn sign(
        master_signature_public_key_file: impl AsRef<Path>,
        user_signature_privte_key_file: impl AsRef<Path>,
        m: &[u8],
    ) -> Signature {
        let mspk = MasterSignaturePublicKey::read_pem_file(master_signature_public_key_file)
            .expect("MasterSignaturePublicKey read_pem_file error!");
        let uspk = UserSignaturePrivateKey::read_pem_file(user_signature_privte_key_file)
            .expect("UserSignaturePrivateKey read_pem_file error!");
        uspk.sign(&mspk, m).expect("sign error")
    }

    /// Deprecated 0.4 helper; signs using PEM key content.
    pub fn sign2(
        master_signature_public_key_pem: &str,
        user_signature_privte_key_pem: &str,
        m: &[u8],
    ) -> Signature {
        let mspk = MasterSignaturePublicKey::from_pem(master_signature_public_key_pem)
            .expect("MasterSignaturePublicKey from_pem error!");
        let uspk = UserSignaturePrivateKey::from_pem(user_signature_privte_key_pem)
            .expect("UserSignaturePrivateKey from_pem error!");
        uspk.sign(&mspk, m).expect("sign error")
    }

    /// Deprecated 0.4 helper; verifies using a master signature public key PEM file.
    pub fn verify(
        master_signature_public_key_file: impl AsRef<Path>,
        user_id: &[u8],
        m: &[u8],
        sig: &Signature,
    ) -> bool {
        let mspk = MasterSignaturePublicKey::read_pem_file(master_signature_public_key_file)
            .expect("MasterSignaturePublicKey read_pem_file error!");
        mspk.verify(user_id, m, sig)
    }

    /// Deprecated 0.4 helper; verifies using master signature public key PEM content.
    pub fn verify2(
        master_signature_public_key_pem: &str,
        user_id: &[u8],
        m: &[u8],
        sig: &Signature,
    ) -> bool {
        let mspk = MasterSignaturePublicKey::from_pem(master_signature_public_key_pem)
            .expect("MasterSignaturePublicKey from_pem error!");
        mspk.verify(user_id, m, sig)
    }
}

//! Deprecated compatibility wrappers for the 0.4 API.

use std::path::Path;

use sec1::der::pem::{LineEnding, PemLabel};

#[allow(deprecated)]
use crate::Sm9;
use crate::{
    EncodeKey, Fn, MasterPrivateKey, MasterPublicKey, MasterSignaturePublicKey, Signature,
    UserPrivateKey, UserSignaturePrivateKey,
};

#[allow(deprecated)]
impl Sm9 {
    /// Deprecated 0.4 helper; writes a master private key PEM file.
    pub fn generate_master_private_key_to_pem(ke: &Fn, path: impl AsRef<Path>) {
        let key = MasterPrivateKey::from_scalar_unchecked(ke.to_slice());
        key.write_pem_file(
            path,
            <MasterPrivateKey as PemLabel>::PEM_LABEL,
            LineEnding::CRLF,
        )
        .expect("write master private key error");
    }

    /// Deprecated 0.4 helper; writes a random master private key PEM file.
    pub fn generate_random_master_private_key_to_pem(path: impl AsRef<Path>) {
        MasterPrivateKey::generate()
            .write_pem_file(
                path,
                <MasterPrivateKey as PemLabel>::PEM_LABEL,
                LineEnding::CRLF,
            )
            .expect("write master private key error");
    }

    /// Deprecated 0.4 helper; derives and writes the master encryption public key.
    pub fn generate_master_public_key_to_pem(
        master_private_key_file: impl AsRef<Path>,
        master_public_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::load_pem_file(master_private_key_file)
            .expect("read master_private_key_file error");
        key.master_public_key()
            .expect("derive master public key error")
            .write_pem_file(
                master_public_key_file,
                <MasterPublicKey as PemLabel>::PEM_LABEL,
                LineEnding::CRLF,
            )
            .expect("write master_public_key_file error");
    }

    /// Deprecated 0.4 helper; derives and writes a user's encryption private key.
    pub fn generate_user_private_key_to_pem(
        master_private_key_file: impl AsRef<Path>,
        user_id: &[u8],
        user_private_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::load_pem_file(master_private_key_file)
            .expect("read master_private_key_file error");
        key.user_private_key(user_id)
            .expect("derive user private key error")
            .write_pem_file(
                user_private_key_file,
                <UserPrivateKey as PemLabel>::PEM_LABEL,
                LineEnding::CRLF,
            )
            .expect("write user_private_key_file error");
    }

    /// Deprecated 0.4 helper; derives and writes the master signature public key.
    pub fn generate_master_signature_public_key_to_pem(
        master_signature_private_key_file: impl AsRef<Path>,
        master_signature_public_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::load_pem_file(master_signature_private_key_file)
            .expect("read master_private_key_file error");
        key.master_signature_public_key()
            .expect("derive master signature public key error")
            .write_pem_file(
                master_signature_public_key_file,
                <MasterSignaturePublicKey as PemLabel>::PEM_LABEL,
                LineEnding::CRLF,
            )
            .expect("write master_signature_public_key_file error");
    }

    /// Deprecated 0.4 helper; derives and writes a user's signature private key.
    pub fn generate_user_signature_private_key_to_pem(
        master_signature_private_key_file: impl AsRef<Path>,
        user_id: &[u8],
        user_signature_private_key_file: impl AsRef<Path>,
    ) {
        let key = MasterPrivateKey::load_pem_file(master_signature_private_key_file)
            .expect("read master_signature_private_key_file error");
        key.user_signature_private_key(user_id)
            .expect("derive user signature private key error")
            .write_pem_file(
                user_signature_private_key_file,
                <UserSignaturePrivateKey as PemLabel>::PEM_LABEL,
                LineEnding::CRLF,
            )
            .expect("write user_signature_private_key_file error");
    }

    /// Deprecated 0.4 helper; encrypts from a master public key PEM file.
    pub fn encrypt(master_public_key_file: impl AsRef<Path>, usr_id: &[u8], txt: &[u8]) -> Vec<u8> {
        MasterPublicKey::load_pem_file(master_public_key_file)
            .expect("read master_public_key_file error")
            .encrypt(usr_id, txt)
            .expect("encrypt error")
    }

    /// Deprecated 0.4 helper; encrypts from master public key PEM content.
    pub fn encrypt2(master_public_key_pem: &str, usr_id: &[u8], txt: &[u8]) -> Vec<u8> {
        MasterPublicKey::parse_pem(master_public_key_pem)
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
        UserPrivateKey::load_pem_file(user_privte_key_file)
            .expect("read user_privte_key_file error")
            .decrypt(usr_id, &m)
            .ok()
    }

    /// Deprecated 0.4 helper; decrypts with user private key PEM content.
    pub fn decrypt2(user_privte_key_pem: &str, usr_id: &[u8], m: Vec<u8>) -> Option<Vec<u8>> {
        UserPrivateKey::parse_pem(user_privte_key_pem)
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
        let mspk = MasterSignaturePublicKey::load_pem_file(master_signature_public_key_file)
            .expect("MasterSignaturePublicKey load_pem_file error!");
        let uspk = UserSignaturePrivateKey::load_pem_file(user_signature_privte_key_file)
            .expect("UserSignaturePrivateKey load_pem_file error!");
        uspk.sign(&mspk, m).expect("sign error")
    }

    /// Deprecated 0.4 helper; signs using PEM key content.
    pub fn sign2(
        master_signature_public_key_pem: &str,
        user_signature_privte_key_pem: &str,
        m: &[u8],
    ) -> Signature {
        let mspk = MasterSignaturePublicKey::parse_pem(master_signature_public_key_pem)
            .expect("MasterSignaturePublicKey from_pem error!");
        let uspk = UserSignaturePrivateKey::parse_pem(user_signature_privte_key_pem)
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
        let mspk = MasterSignaturePublicKey::load_pem_file(master_signature_public_key_file)
            .expect("MasterSignaturePublicKey load_pem_file error!");
        mspk.verify(user_id, m, sig)
    }

    /// Deprecated 0.4 helper; verifies using master signature public key PEM content.
    pub fn verify2(
        master_signature_public_key_pem: &str,
        user_id: &[u8],
        m: &[u8],
        sig: &Signature,
    ) -> bool {
        let mspk = MasterSignaturePublicKey::parse_pem(master_signature_public_key_pem)
            .expect("MasterSignaturePublicKey from_pem error!");
        mspk.verify(user_id, m, sig)
    }
}

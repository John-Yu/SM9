//! SM9 digital signature generation (GM/T 0044.2-2016).

use rand::{CryptoRng, RngCore, rng};
use signature::{Error as SignatureError, Signer};
use sm9_core::{G1, Group, fast_pairing};

use crate::key::{MasterSignaturePublicKey, UserSignaturePrivateKey};
use crate::{Error, Fn, Signature, hash_2};

impl UserSignaturePrivateKey {
    /// Sign `message` using this user's signature private key and the
    /// master signature public key, with the operating system RNG.
    pub fn sign(
        &self,
        master_public_key: &MasterSignaturePublicKey,
        message: &[u8],
    ) -> Result<Signature, Error> {
        self.sign_with_rng(&mut rng(), master_public_key, message)
    }

    /// Sign `message` using the supplied RNG.
    pub fn sign_with_rng<R: RngCore + CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        master_public_key: &MasterSignaturePublicKey,
        message: &[u8],
    ) -> Result<Signature, Error> {
        // A1: Compute the element g = e(P1, Ppub-s)
        let pub_s = master_public_key.to_g2()?;
        let ds = self.to_g1()?;
        let g = fast_pairing(G1::one(), pub_s);
        loop {
            // A2: Generate a random integer r in [1, N-1]
            let r = Fn::random(rng);
            if r.is_zero() {
                continue;
            }
            // A3: Compute the element w = g^r
            let w = g.pow(r);
            // A4: Compute the integer h = H2(M || w, N)
            let mut z = Vec::with_capacity(message.len() + 384);
            z.extend_from_slice(message);
            z.extend_from_slice(&w.to_slice());
            let h = hash_2(&z).ok_or(Error::InvalidKey)?;
            // A5: Compute the integer l = (r - h) mod N; if l = 0, go to Step A2
            let l = r - h;
            if l.is_zero() {
                continue;
            }
            // A6: Compute the element S = [l]ds
            let s = ds * l;
            // A7: Output (h, S), with S in uncompressed form (GM/T 0044.1-2016, 6.2.8)
            return Signature::try_new(&h.to_slice(), &s.to_uncompressed());
        }
    }
}

/// SM9 signing key combining a user's signature private key with the master
/// signature public key.
#[derive(Clone, Debug)]
pub struct SigningKey {
    user_private_key: UserSignaturePrivateKey,
    master_public_key: MasterSignaturePublicKey,
}

impl SigningKey {
    /// Create a signing key from a user's signature private key and the
    /// master signature public key.
    pub fn new(
        user_private_key: &UserSignaturePrivateKey,
        master_public_key: &MasterSignaturePublicKey,
    ) -> Self {
        Self {
            user_private_key: user_private_key.clone(),
            master_public_key: master_public_key.clone(),
        }
    }

    /// Sign `message` using the operating system RNG.
    pub fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        self.user_private_key.sign(&self.master_public_key, message)
    }

    /// Sign `message` using the supplied RNG.
    pub fn sign_with_rng<R: RngCore + CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Signature, Error> {
        self.user_private_key
            .sign_with_rng(rng, &self.master_public_key, message)
    }
}

// `Signer` trait impl
impl Signer<Signature> for SigningKey {
    fn try_sign(&self, message: &[u8]) -> Result<Signature, SignatureError> {
        self.sign(message).map_err(|_| SignatureError::new())
    }
}

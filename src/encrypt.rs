//! SM9 key encapsulation mechanism and public key encryption (GM/T 0044.4-2016).

use hmac::{Hmac, KeyInit, Mac};
use rand::{CryptoRng, RngCore, rng};
use sm3::Sm3;
use sm9_core::{G1, G2, Group, fast_pairing};

use crate::key::{MasterPublicKey, UserPrivateKey, parse_g1};
use crate::{Error, Fn, SM9_HID_ENC, SharedSecret, hash_1_with_hid, kdf};

type HmacSm3 = Hmac<Sm3>;

/// The encapsulated key `C` produced by SM9 key encapsulation:
/// a 64-byte uncompressed G1 point (x || y).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncapsulatedKey([u8; 64]);

impl EncapsulatedKey {
    /// Parse an encapsulated key from its 64-byte uncompressed G1 encoding.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 64 {
            return Err(Error::InvalidKey);
        }
        parse_g1(bytes)?;
        let mut key = [0u8; 64];
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// The 64-byte uncompressed G1 encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn from_point(point: G1) -> Self {
        Self(point.to_slice())
    }
}

impl AsRef<[u8]> for EncapsulatedKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for EncapsulatedKey {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_slice(bytes)
    }
}

impl MasterPublicKey {
    /// Encrypt `plaintext` for `user_id` using the operating system RNG.
    ///
    /// The ciphertext is returned as `C1 || C3 || C2`: a 64-byte G1 point `C1`,
    /// a 32-byte HMAC-SM3 tag `C3`, and `C2` (the same length as the plaintext).
    pub fn encrypt(&self, user_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.encrypt_with_rng(&mut rng(), user_id, plaintext)
    }

    /// Encrypt `plaintext` for `user_id` using the supplied RNG.
    pub fn encrypt_with_rng<R: RngCore + CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        user_id: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let klen = plaintext
            .len()
            .checked_add(32)
            .ok_or(Error::InvalidLength)?;
        let (key, c1) = self.encapsulate_raw(rng, user_id, klen)?;
        let (k1, k2) = key.split_at(plaintext.len());

        // C2 = M ^ K1
        let mut c2 = Vec::with_capacity(plaintext.len());
        c2.extend(plaintext.iter().zip(k1.iter()).map(|(m, k)| m ^ k));

        // C3 = MAC(K2, C2)
        let mut mac = HmacSm3::new_from_slice(k2).map_err(|_| Error::InvalidLength)?;
        mac.update(&c2);
        let c3 = mac.finalize().into_bytes();

        // Output C = C1 || C3 || C2
        let mut ciphertext = Vec::with_capacity(64 + 32 + c2.len());
        ciphertext.extend_from_slice(&c1.to_slice());
        ciphertext.extend_from_slice(&c3);
        ciphertext.extend_from_slice(&c2);
        Ok(ciphertext)
    }

    /// Encapsulate a fresh shared secret of `klen` bytes for `user_id`
    /// using the operating system RNG.
    ///
    /// Returns the encapsulated key `C` (to be sent to the recipient) and the
    /// derived shared secret `K = KDF(C || w || user_id, klen)`.
    pub fn encapsulate(
        &self,
        user_id: &[u8],
        klen: usize,
    ) -> Result<(EncapsulatedKey, SharedSecret), Error> {
        self.encapsulate_with_rng(&mut rng(), user_id, klen)
    }

    /// Encapsulate a fresh shared secret of `klen` bytes for `user_id`
    /// using the supplied RNG.
    pub fn encapsulate_with_rng<R: RngCore + CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        user_id: &[u8],
        klen: usize,
    ) -> Result<(EncapsulatedKey, SharedSecret), Error> {
        let (key, c) = self.encapsulate_raw(rng, user_id, klen)?;
        Ok((EncapsulatedKey::from_point(c), SharedSecret::new(key)))
    }

    // SM9 identity-based cryptographic algorithms
    // Part 4: Key encapsulation mechanism and public key encryption algorithm
    // 6.1.1 Key encapsulation algorithm
    fn encapsulate_raw<R: RngCore + CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        user_id: &[u8],
        klen: usize,
    ) -> Result<(Vec<u8>, G1), Error> {
        if klen == 0 {
            return Err(Error::InvalidLength);
        }
        let pube = self.to_g1()?;
        // A1: Q = [H1(ID || hid, N)]P1 + Ppub-e
        let h1 = hash_1_with_hid(user_id, SM9_HID_ENC)?;
        let q = G1::one() * h1 + pube;
        // A4: g = e(Ppub-e, P2)
        let g = fast_pairing(pube, G2::one());
        loop {
            // A2: rand r in [1, N-1]
            let r = Fn::random(rng);
            if r.is_zero() {
                continue;
            }
            // A3: C1 = [r]Q
            let c = r * q;
            // A5: w = g^r
            let w = g.pow(r);
            // A6: K = KDF(C1 || w || ID_B, klen); if K is all zero, go to A2
            let mut z = Vec::with_capacity(64 + 384 + user_id.len());
            z.extend_from_slice(&c.to_slice());
            z.extend_from_slice(&w.to_slice());
            z.extend_from_slice(user_id);
            let k = kdf(&z, klen)?;
            if !k.iter().all(|&b| b == 0) {
                // A7: output (K, C1)
                return Ok((k, c));
            }
        }
    }
}

impl UserPrivateKey {
    /// Decrypt a ciphertext produced by [`MasterPublicKey::encrypt`].
    ///
    /// # Errors
    /// Returns [`Error::InvalidCiphertext`] if the ciphertext is truncated or
    /// `C1` is not a valid G1 point, and [`Error::DecryptionFailed`] if the
    /// HMAC-SM3 tag does not verify.
    pub fn decrypt(&self, user_id: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() < 96 {
            return Err(Error::InvalidCiphertext);
        }
        // ciphertext = C1 || C3 || C2
        let (c1, rest) = ciphertext.split_at(64);
        let (c3, c2) = rest.split_at(32);
        // B1: Convert the data type of C1 to a point on the elliptic curve
        let c = parse_g1(c1).map_err(|_| Error::InvalidCiphertext)?;
        let klen = c2.len().checked_add(32).ok_or(Error::InvalidLength)?;
        let key = self.decapsulate_raw(user_id, &c, klen)?;
        let (k1, k2) = key.split_at(c2.len());

        // B4: compute u = MAC(K2, C2); if u != C3, report an error and exit
        let mut mac = HmacSm3::new_from_slice(k2).map_err(|_| Error::InvalidLength)?;
        mac.update(c2);
        mac.verify_slice(c3).map_err(|_| Error::DecryptionFailed)?;

        // B3: compute M = C2 ^ K1
        let mut plaintext = Vec::with_capacity(c2.len());
        plaintext.extend(c2.iter().zip(k1.iter()).map(|(c, k)| c ^ k));
        Ok(plaintext)
    }

    /// Decapsulate a shared secret from `encapsulated_key` for `user_id`.
    ///
    /// `klen` must match the length requested by [`MasterPublicKey::encapsulate`].
    pub fn decapsulate(
        &self,
        user_id: &[u8],
        encapsulated_key: &EncapsulatedKey,
        klen: usize,
    ) -> Result<SharedSecret, Error> {
        let c = parse_g1(encapsulated_key.as_bytes()).map_err(|_| Error::InvalidKey)?;
        Ok(SharedSecret::new(self.decapsulate_raw(user_id, &c, klen)?))
    }

    // SM9 identity-based cryptographic algorithms
    // Part 4: Key encapsulation mechanism and public key encryption algorithm
    // 6.2.1 Decapsulation algorithm
    fn decapsulate_raw(&self, user_id: &[u8], c: &G1, klen: usize) -> Result<Vec<u8>, Error> {
        if klen == 0 {
            return Err(Error::InvalidLength);
        }
        let de = self.to_g2()?;
        // B2: w = e(C, de)
        let w = fast_pairing(*c, de);
        // B3: K = KDF(C || w || ID, klen)
        let mut z = Vec::with_capacity(64 + 384 + user_id.len());
        z.extend_from_slice(&c.to_slice());
        z.extend_from_slice(&w.to_slice());
        z.extend_from_slice(user_id);
        kdf(&z, klen)
    }
}

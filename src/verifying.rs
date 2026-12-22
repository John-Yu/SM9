//! SM9 digital signature verification (GM/T 0044.2-2016).

use signature::{Error as SignatureError, Verifier};
use sm9_core::{G1, G2, Group, fast_pairing};

use crate::key::{MasterSignaturePublicKey, parse_g1};
use crate::{Error, Fn, SM9_HID_SIGN, Signature, hash_1_with_hid, hash_2};

impl MasterSignaturePublicKey {
    /// Verify `signature` on `message` for the given signer identity.
    /// Returns `false` for malformed signatures or keys.
    pub fn verify(&self, user_id: &[u8], message: &[u8], signature: &Signature) -> bool {
        // B1: Convert the data type of h to an integer
        let Some(h) = Fn::from_slice(signature.h()) else {
            return false;
        };
        // B2: Convert the data type of S' to a point on the elliptic curve
        let Ok(s) = parse_g1(signature.s()) else {
            return false;
        };
        let Ok(pub_s) = self.to_g2() else {
            return false;
        };
        // B3: Compute the element g = e(P1, Ppub-s)
        let g = fast_pairing(G1::one(), pub_s);
        // B4: Compute the element t = g^h
        let t = g.pow(h);
        // B5: Compute the integer h1 = H1(ID_A || hid, N)
        let Ok(h1) = hash_1_with_hid(user_id, SM9_HID_SIGN) else {
            return false;
        };
        // B6: Compute the element P = [h1]P2 + Ppub-s
        let p = G2::one() * h1 + pub_s;
        // B7: Compute the element u = e(S, P)
        let u = fast_pairing(s, p);
        // B8: Compute the element w' = u * t
        let w = u * t;
        // B9: Compute h2 = H2(M' || w', N) and check whether h2 = h'
        let mut z = Vec::with_capacity(message.len() + 384);
        z.extend_from_slice(message);
        z.extend_from_slice(&w.to_slice());
        let Some(h2) = hash_2(&z) else {
            return false;
        };
        h2 == h
    }
}

/// Verifying key binding a signer's identity to a master signature public key.
#[derive(Clone, Debug)]
pub struct VerifyingKey {
    public_key: MasterSignaturePublicKey,
    user_id: Vec<u8>,
}

impl VerifyingKey {
    /// Create a verifying key for `user_id` and the master signature public key.
    pub fn new(user_id: &[u8], public_key: &MasterSignaturePublicKey) -> Result<Self, Error> {
        if user_id.is_empty() {
            return Err(Error::InvalidUserId);
        }
        Ok(Self {
            public_key: public_key.clone(),
            user_id: user_id.to_vec(),
        })
    }

    /// Verify `signature` on `message`.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        self.public_key.verify(&self.user_id, message, signature)
    }
}

// `Verifier` trait impl
impl Verifier<Signature> for VerifyingKey {
    fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), SignatureError> {
        if self.public_key.verify(&self.user_id, message, signature) {
            Ok(())
        } else {
            Err(SignatureError::new())
        }
    }
}

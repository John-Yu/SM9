//! Deprecated 0.4 key encapsulation traits.
//!
//! Prefer [`MasterPublicKey::encapsulate`](crate::MasterPublicKey::encapsulate),
//! [`UserPrivateKey::decapsulate`](crate::UserPrivateKey::decapsulate) and
//! [`EncapsulatedKey`](crate::EncapsulatedKey).
#![allow(deprecated)]

use crate::key::{MasterPublicKey, UserPrivateKey};
use crate::{Fn, SM9_HID_ENC, hash_1};
use core::fmt::{Debug, Error};
use generic_array::{ArrayLength, GenericArray, typenum};
use rand::RngCore;
use sm9_core::{G1, G2, Group, fast_pairing};

// The size of an encapped key. This is the number of bytes in an uncompressed G1 point
type NEnc = typenum::U64;

/// Deprecated 0.4 encapsulated key: the byte representation of a G1 point.
#[deprecated(note = "use EncapsulatedKey")]
#[derive(Debug)]
pub struct Sm9EncappedKey(GenericArray<u8, NEnc>);

/// Trait implemented by concrete types that represent an encapsulated key.
#[deprecated(note = "use EncapsulatedKey")]
pub trait EncappedKey: AsRef<[u8]> + Debug + Sized {
    /// The size, in bytes, of an encapsulated key.
    type EncappedKeySize: ArrayLength;

    /// The size, in bytes, of the shared secret that this KEM produces.
    type SharedSecretSize: ArrayLength;

    /// Represents the identity key of an encapsulator.
    type SenderPublicKey;

    /// The public key of a decapsulator.
    type RecipientPublicKey;

    /// Parses an encapsulated key from its byte representation.
    fn from_bytes(bytes: &GenericArray<u8, Self::EncappedKeySize>) -> Result<Self, Error>;

    /// Borrows a byte slice representing the serialized form of this encapsulated key.
    fn as_bytes(&self) -> &GenericArray<u8, Self::EncappedKeySize> {
        GenericArray::from_slice(self.as_ref())
    }
}

/// The shared secret that results from key encapsulation.
#[deprecated(note = "use crate::SharedSecret")]
pub struct SharedSecret<EK: EncappedKey>(GenericArray<u8, EK::SharedSecretSize>);

#[allow(deprecated)]
impl<EK: EncappedKey> SharedSecret<EK> {
    /// Constructs a new `SharedSecret` by wrapping the given bytes.
    pub fn new(bytes: GenericArray<u8, EK::SharedSecretSize>) -> Self {
        SharedSecret(bytes)
    }

    /// Returns borrowed bytes representing the shared secret.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[allow(deprecated)]
impl EncappedKey for Sm9EncappedKey {
    type SharedSecretSize = typenum::U384;
    type EncappedKeySize = NEnc;
    type SenderPublicKey = MasterPublicKey;
    type RecipientPublicKey = GenericArray<u8, typenum::U128>;

    fn from_bytes(bytes: &GenericArray<u8, Self::EncappedKeySize>) -> Result<Self, Error> {
        Ok(Sm9EncappedKey(*bytes))
    }
}

impl AsRef<[u8]> for Sm9EncappedKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Deprecated 0.4 shared secret alias.
#[deprecated(note = "use crate::SharedSecret")]
pub type Sm9SharedSecret = SharedSecret<Sm9EncappedKey>;

/// Represents the functionality of a key encapsulator.
#[deprecated(note = "use MasterPublicKey::encapsulate")]
pub trait Encapsulator<EK: EncappedKey> {
    /// Attempts to encapsulate a fresh shared secret with the given recipient.
    fn try_encap<R: RngCore + ?Sized>(
        &self,
        csprng: &mut R,
        recip_pubkey: &EK::RecipientPublicKey,
    ) -> Result<(EK, SharedSecret<EK>), Error>;
}

/// Represents the functionality of a key decapsulator.
#[deprecated(note = "use UserPrivateKey::decapsulate")]
pub trait Decapsulator<EK: EncappedKey> {
    /// Attempts to decapsulate the given encapsulated key.
    fn try_decap(&self, encapped_key: &EK) -> Result<SharedSecret<EK>, Error>;
}

#[allow(deprecated)]
impl Encapsulator<Sm9EncappedKey> for <Sm9EncappedKey as EncappedKey>::SenderPublicKey {
    fn try_encap<R: RngCore + ?Sized>(
        &self,
        csprng: &mut R,
        recip_pubkey: &<Sm9EncappedKey as EncappedKey>::RecipientPublicKey,
    ) -> Result<(Sm9EncappedKey, Sm9SharedSecret), Error> {
        let mut user_id = Vec::<u8>::new();
        for b in recip_pubkey {
            if *b != 0 {
                user_id.push(*b);
            } else {
                break;
            }
        }
        let mut z = Vec::<u8>::new();
        z.extend_from_slice(user_id.as_ref());
        z.push(SM9_HID_ENC);
        let h1 = hash_1(z.as_slice()).unwrap();
        let g1 = G1::one() * h1;
        let pube = self.to_g1().expect("MasterPublicKey error");
        let q = g1 + pube;
        // A4: g = e(Ppube, P2)
        let g = fast_pairing(pube, G2::one());

        // A2: rand r in [1, N-1]
        let r = Fn::random(csprng);
        // A3: C1 = r * Q
        let c = r * q;
        // A5: w = g^r
        let w = g.pow(r);

        let encapped_key =
            Sm9EncappedKey::from_bytes(GenericArray::from_slice(c.to_slice().as_ref()))?;
        let shared_secret = Sm9SharedSecret::new(*GenericArray::from_slice(w.to_slice().as_ref()));

        Ok((encapped_key, shared_secret))
    }
}

#[allow(deprecated)]
impl Decapsulator<Sm9EncappedKey> for UserPrivateKey {
    fn try_decap(&self, encapped_key: &Sm9EncappedKey) -> Result<Sm9SharedSecret, Error> {
        let de = self.to_g2().expect("UserPrivateKey error");
        let c = G1::from_slice(encapped_key.as_ref()).unwrap();
        // B2: w = e(C, de);
        let w = fast_pairing(c, de);
        let shared_secret = Sm9SharedSecret::new(*GenericArray::from_slice(w.to_slice().as_ref()));
        Ok(shared_secret)
    }
}

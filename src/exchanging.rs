//! SM9 key exchange protocol (GM/T 0044.3-2016).
#![allow(deprecated)]

use core::fmt;
use generic_array::{ArrayLength, GenericArray, typenum};
use rand::{CryptoRng, RngCore, rng};
use sm3::{Digest, Sm3};
use sm9_core::{G1, G2, Group, fast_pairing};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error as Sm9Error;
use crate::key::{MasterPublicKey, UserPrivateKey, parse_g1};
use crate::{Fn, SM9_HID_ENC, hash_1_with_hid, kdf};

/// A 64-byte uncompressed G1 point exchanged as an ephemeral public key
/// (`R_A` or `R_B`) during the SM9 key exchange protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EphemeralKey([u8; 64]);

impl EphemeralKey {
    /// Parse an ephemeral key from its 64-byte uncompressed G1 encoding.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Sm9Error> {
        if bytes.len() != 64 {
            return Err(Sm9Error::InvalidKey);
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

impl AsRef<[u8]> for EphemeralKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for EphemeralKey {
    type Error = Sm9Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Sm9Error> {
        Self::try_from_slice(bytes)
    }
}

/// A 32-byte confirmation value (`S_A` or `S_B`) sent to the peer to confirm
/// possession of the shared secret.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct ConfirmableSecret([u8; 32]);

impl fmt::Debug for ConfirmableSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfirmableSecret(<redacted>)")
    }
}

impl ConfirmableSecret {
    /// Parse a confirmation value from 32 bytes.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Sm9Error> {
        if bytes.len() != 32 {
            return Err(Sm9Error::InvalidLength);
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(bytes);
        Ok(Self(secret))
    }

    /// The 32-byte confirmation value.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for ConfirmableSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for ConfirmableSecret {
    type Error = Sm9Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Sm9Error> {
        Self::try_from_slice(bytes)
    }
}

/// Deprecated 0.4 key exchange error type.
#[deprecated(note = "use sm9::Error")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("error key exchanging!")
    }
}

/// Deprecated 0.4 fixed-size key exchange secret.
#[deprecated(note = "use EphemeralKey, ConfirmableSecret or SharedSecret")]
#[derive(Clone, Debug, Default, Eq, PartialEq, ZeroizeOnDrop)]
pub struct Secret<N: ArrayLength>(GenericArray<u8, N>);

impl<N: ArrayLength> Zeroize for Secret<N> {
    fn zeroize(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl<N: ArrayLength> Secret<N> {
    /// Constructs a new `Secret` by wrapping the given bytes.
    pub fn new(bytes: GenericArray<u8, N>) -> Self {
        Secret(bytes)
    }

    /// Converts a slice to a generic array reference with inferred length.
    ///
    /// # Panics
    /// Panics if the slice length does not equal the length of the array.
    pub fn from_slice(slice: &[u8]) -> Self {
        Secret(GenericArray::<u8, N>::from_slice(slice).clone())
    }

    /// Extracts a slice containing the entire array.
    pub const fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Deprecated 0.4 key exchange shared secret type.
#[deprecated(note = "use crate::SharedSecret")]
pub type SharedSecret = Secret<typenum::U16>;

/// Deprecated 0.4 ephemeral secret type.
#[deprecated(note = "use EphemeralKey")]
pub type EphemeralSecret = Secret<typenum::U64>;

/// Deprecated 0.4 confirmation value type.
#[deprecated(note = "use ConfirmableSecret")]
pub type ComfirmableSecret = Secret<typenum::U32>;

/// State machine for the SM9 key exchange protocol.
///
/// One party is created with [`KeyExchanger::initiator`], the other with
/// [`KeyExchanger::responder`]. Both parties:
///
/// 1. generate an ephemeral key with [`generate_ephemeral_key`](Self::generate_ephemeral_key)
///    and send it to the peer;
/// 2. derive the shared secret with
///    [`derive_shared_secret`](Self::derive_shared_secret);
/// 3. optionally exchange confirmation values created with
///    [`confirmable_secret`](Self::confirmable_secret) and checked with
///    [`confirm`](Self::confirm).
#[derive(Clone, Debug)]
pub struct KeyExchanger {
    public_key: MasterPublicKey,
    user_key: UserPrivateKey,
    user_id: Vec<u8>,
    is_initiator: bool,
    r: Option<Fn>,
    peer_id: Option<Vec<u8>>,
    own_ephemeral: Option<EphemeralKey>,
    s1: Option<ConfirmableSecret>,
    s2: Option<ConfirmableSecret>,
}

impl KeyExchanger {
    /// Create the initiator side (party A) of the key exchange.
    pub fn initiator(
        user_id: &[u8],
        user_key: &UserPrivateKey,
        public_key: &MasterPublicKey,
    ) -> Result<Self, Sm9Error> {
        Self::with_role(user_id, user_key, public_key, true)
    }

    /// Create the responder side (party B) of the key exchange.
    pub fn responder(
        user_id: &[u8],
        user_key: &UserPrivateKey,
        public_key: &MasterPublicKey,
    ) -> Result<Self, Sm9Error> {
        Self::with_role(user_id, user_key, public_key, false)
    }

    /// Deprecated 0.4 constructor; use [`initiator`](Self::initiator) or
    /// [`responder`](Self::responder).
    #[deprecated(note = "use KeyExchanger::initiator or KeyExchanger::responder")]
    pub fn new(
        user_id: &[u8],
        user_key: &UserPrivateKey,
        public_key: &MasterPublicKey,
        is_initiator: bool,
    ) -> Result<Self, Error> {
        Self::with_role(user_id, user_key, public_key, is_initiator).map_err(|_| Error)
    }

    fn with_role(
        user_id: &[u8],
        user_key: &UserPrivateKey,
        public_key: &MasterPublicKey,
        is_initiator: bool,
    ) -> Result<Self, Sm9Error> {
        if user_id.is_empty() {
            return Err(Sm9Error::InvalidUserId);
        }
        user_key.to_g2()?;
        public_key.to_g1()?;
        Ok(Self {
            public_key: public_key.clone(),
            user_key: user_key.clone(),
            user_id: user_id.to_vec(),
            is_initiator,
            r: None,
            peer_id: None,
            own_ephemeral: None,
            s1: None,
            s2: None,
        })
    }

    /// Generate this party's ephemeral key for `peer_id` using the operating
    /// system RNG and return it for transmission to the peer.
    pub fn generate_ephemeral_key(&mut self, peer_id: &[u8]) -> Result<EphemeralKey, Sm9Error> {
        self.generate_ephemeral_key_with_rng(&mut rng(), peer_id)
    }

    /// Generate this party's ephemeral key for `peer_id` using the supplied RNG.
    pub fn generate_ephemeral_key_with_rng<R: RngCore + CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        peer_id: &[u8],
    ) -> Result<EphemeralKey, Sm9Error> {
        if peer_id.is_empty() {
            return Err(Sm9Error::InvalidUserId);
        }
        // Step 1: compute Q = [H1(peer_id || hid, N)]P1 + Ppub-e
        let pube = self.public_key.to_g1()?;
        let h1 = hash_1_with_hid(peer_id, SM9_HID_ENC)?;
        let q = G1::one() * h1 + pube;
        // Step 2/3: generate a random r in [1, N-1] and compute R = [r]Q
        let r = loop {
            let r = Fn::random(rng);
            if !r.is_zero() {
                break r;
            }
        };
        let own = EphemeralKey::from_point(r * q);
        self.r = Some(r);
        self.peer_id = Some(peer_id.to_vec());
        self.own_ephemeral = Some(own.clone());
        // Invalidate any secret derived from an earlier ephemeral key.
        self.s1 = None;
        self.s2 = None;
        Ok(own)
    }

    /// Deprecated 0.4 name for
    /// [`generate_ephemeral_key`](Self::generate_ephemeral_key).
    #[deprecated(note = "use KeyExchanger::generate_ephemeral_key")]
    pub fn generate_ephemeral_secret(&mut self, peer_id: &[u8]) -> Result<EphemeralSecret, Error> {
        let key = self.generate_ephemeral_key(peer_id).map_err(|_| Error)?;
        Ok(EphemeralSecret::from_slice(key.as_bytes()))
    }

    /// Derive the 16-byte shared secret from the peer's ephemeral key.
    pub fn derive_shared_secret(
        &mut self,
        peer_ephemeral: &EphemeralKey,
    ) -> Result<crate::SharedSecret, Sm9Error> {
        let r = self.r.ok_or(Sm9Error::InvalidState)?;
        let peer_id = self.peer_id.clone().ok_or(Sm9Error::InvalidState)?;
        let own = self.own_ephemeral.clone().ok_or(Sm9Error::InvalidState)?;
        let de = self.user_key.to_g2()?;
        let pube = self.public_key.to_g1()?;
        let g = fast_pairing(pube, G2::one());
        let peer_point = parse_g1(peer_ephemeral.as_bytes())?;

        let (id_a, id_b, ra, rb, g1, g2, g3) = if self.is_initiator {
            // Initiator A: R_A = own, R_B = peer
            let g1 = g.pow(r);
            let g2 = fast_pairing(peer_point, de);
            let g3 = g2.pow(r);
            (
                self.user_id.as_slice(),
                peer_id.as_slice(),
                own.as_bytes(),
                peer_ephemeral.as_bytes(),
                g1,
                g2,
                g3,
            )
        } else {
            // Responder B: R_A = peer, R_B = own
            let g1 = fast_pairing(peer_point, de);
            let g2 = g.pow(r);
            let g3 = g1.pow(r);
            (
                peer_id.as_slice(),
                self.user_id.as_slice(),
                peer_ephemeral.as_bytes(),
                own.as_bytes(),
                g1,
                g2,
                g3,
            )
        };
        // Step 7: SK = KDF(ID_A || ID_B || R_A || R_B || g1' || g2' || g3', klen)
        let mut z = Vec::with_capacity(id_a.len() + id_b.len() + 128 + 3 * 384);
        z.extend_from_slice(id_a);
        z.extend_from_slice(id_b);
        z.extend_from_slice(ra);
        z.extend_from_slice(rb);
        z.extend_from_slice(&g1.to_slice());
        z.extend_from_slice(&g2.to_slice());
        z.extend_from_slice(&g3.to_slice());
        let sk = kdf(&z, 16)?;

        // S1 = Hv(0x82 || g1' || Hv(g2' || g3' || ID_A || ID_B || R_A || R_B))
        // S2 = Hv(0x83 || g1' || Hv(g2' || g3' || ID_A || ID_B || R_A || R_B))
        let mut inner = Vec::with_capacity(2 * 384 + id_a.len() + id_b.len() + 128);
        inner.extend_from_slice(&g2.to_slice());
        inner.extend_from_slice(&g3.to_slice());
        inner.extend_from_slice(id_a);
        inner.extend_from_slice(id_b);
        inner.extend_from_slice(ra);
        inner.extend_from_slice(rb);
        let ha2 = Sm3::digest(&inner);

        let mut outer = Vec::with_capacity(1 + 384 + ha2.len());
        outer.push(0x82);
        outer.extend_from_slice(&g1.to_slice());
        outer.extend_from_slice(&ha2[..]);
        let s1 = Sm3::digest(&outer);
        self.s1 = Some(ConfirmableSecret::try_from_slice(&s1[..])?);

        outer[0] = 0x83;
        let s2 = Sm3::digest(&outer);
        self.s2 = Some(ConfirmableSecret::try_from_slice(&s2[..])?);

        Ok(crate::SharedSecret::new(sk))
    }

    /// Deprecated 0.4 name and signature; use
    /// [`derive_shared_secret`](Self::derive_shared_secret).
    #[deprecated(note = "use KeyExchanger::derive_shared_secret")]
    pub fn generate_shared_secret(&mut self, es: &EphemeralSecret) -> Result<SharedSecret, Error> {
        let peer_ephemeral = EphemeralKey::try_from_slice(es.as_slice()).map_err(|_| Error)?;
        let shared = self
            .derive_shared_secret(&peer_ephemeral)
            .map_err(|_| Error)?;
        Ok(SharedSecret::from_slice(shared.as_bytes()))
    }

    /// Return this party's confirmation value to send to the peer.
    ///
    /// The responder returns `S_B` (checked by the initiator) and the
    /// initiator returns `S_A` (checked by the responder).
    pub fn confirmable_secret(&self) -> Result<ConfirmableSecret, Sm9Error> {
        let (s1, s2) = match (&self.s1, &self.s2) {
            (Some(s1), Some(s2)) => (s1, s2),
            _ => return Err(Sm9Error::InvalidState),
        };
        Ok(if self.is_initiator {
            s2.clone()
        } else {
            s1.clone()
        })
    }

    /// Deprecated 0.4 name for
    /// [`confirmable_secret`](Self::confirmable_secret).
    #[deprecated(note = "use KeyExchanger::confirmable_secret")]
    pub fn generate_comfirmable_secret(&self) -> Result<ComfirmableSecret, Error> {
        let secret = self.confirmable_secret().map_err(|_| Error)?;
        Ok(ComfirmableSecret::from_slice(secret.as_bytes()))
    }

    /// Check the peer's confirmation value.
    pub fn confirm(&self, peer_secret: &ConfirmableSecret) -> Result<bool, Sm9Error> {
        let (s1, s2) = match (&self.s1, &self.s2) {
            (Some(s1), Some(s2)) => (s1, s2),
            _ => return Err(Sm9Error::InvalidState),
        };
        Ok(if self.is_initiator {
            s1 == peer_secret
        } else {
            s2 == peer_secret
        })
    }

    /// Deprecated 0.4 name for [`confirm`](Self::confirm).
    #[deprecated(note = "use KeyExchanger::confirm")]
    pub fn comfirm(&self, cs: &ComfirmableSecret) -> Result<bool, Error> {
        let peer_secret = ConfirmableSecret::try_from_slice(cs.as_slice()).map_err(|_| Error)?;
        self.confirm(&peer_secret).map_err(|_| Error)
    }
}

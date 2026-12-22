#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod compat;
mod encapsulating;
mod encrypt;
mod error;
pub mod exchanging;
mod key;
mod signing;
mod verifying;

use core::fmt;
use sm3::{Digest, Sm3};
use zeroize::Zeroizing;

#[allow(deprecated)]
pub use crate::encapsulating::{Decapsulator, EncappedKey, Encapsulator, Sm9EncappedKey};
pub use crate::encrypt::EncapsulatedKey;
pub use crate::error::Error;
#[allow(deprecated)]
pub use crate::exchanging::{ComfirmableSecret, EphemeralSecret};
pub use crate::exchanging::{ConfirmableSecret, EphemeralKey, KeyExchanger};

/// Deprecated 0.4 static API.
///
/// This type keeps the 0.4 file-path and PEM-string helpers available as thin
/// wrappers around the typed key API. New code should use the methods on the key
/// types directly; see the README migration table.
#[deprecated(note = "use the typed key API instead; see the README migration table")]
pub struct Sm9;
pub use crate::key::{
    EncodeKey, MasterPrivateKey, MasterPublicKey, MasterSignaturePublicKey, UserPrivateKey,
    UserSignaturePrivateKey,
};
pub use crate::signing::SigningKey;
pub use crate::verifying::VerifyingKey;
/// Prime field with N elements, where N is the order of the cyclic groups G1, G2 and GT.
pub use sm9_core::Fr as Fn;

const SM9_HID_SIGN: u8 = 1;
const SM9_HID_ENC: u8 = 3;

/// SM9 signature serialized as bytes: 32-byte `h` followed by a 65-byte uncompressed G1 point `S`.
pub type SignatureBytes = [u8; Signature::BYTE_SIZE];

/// A shared secret produced by SM9 key encapsulation or key exchange.
///
/// The secret bytes are zeroized when the value is dropped.
#[derive(Clone, Eq, PartialEq)]
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the shared secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Length of the shared secret in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the shared secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// SM9 signature: a 32-byte `h` followed by a 65-byte uncompressed G1 point `S`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Signature(
    // (h, s)
    [u8; Signature::BYTE_SIZE],
);

impl Default for Signature {
    fn default() -> Self {
        Self([0u8; Self::BYTE_SIZE])
    }
}

impl Signature {
    /// Size of an encoded SM9 signature in bytes.
    pub const BYTE_SIZE: usize = 32 + 65;

    /// Create a signature from a 32-byte `h` and a 65-byte uncompressed G1 point `S`.
    pub fn try_new(h: &[u8], s: &[u8]) -> Result<Self, Error> {
        if h.len() != 32 || s.len() != 65 {
            return Err(Error::InvalidSignature);
        }
        if s[0] != 4 || key::parse_g1(s).is_err() {
            return Err(Error::InvalidSignature);
        }
        let mut sig = [0u8; Self::BYTE_SIZE];
        sig[..32].copy_from_slice(h);
        sig[32..].copy_from_slice(s);
        Ok(Self(sig))
    }

    fn from_legacy_parts(h: &[u8], s: &[u8]) -> Option<Self> {
        if h.len() != 32 || s.len() != 65 {
            return None;
        }
        let mut sig = [0u8; Self::BYTE_SIZE];
        sig[..32].copy_from_slice(h);
        sig[32..].copy_from_slice(s);
        Some(Self(sig))
    }

    /// Deprecated 0.4 method; use [`Signature::try_new`].
    ///
    /// Like the 0.4 method, this only checks the component lengths and does not
    /// validate the point encoding.
    #[deprecated(note = "use Signature::try_new")]
    pub fn new(h: &[u8], s: &[u8]) -> Option<Self> {
        Self::from_legacy_parts(h, s)
    }

    /// The 32-byte `h` component.
    pub fn h(&self) -> &[u8] {
        &self.0[..32]
    }

    /// The 65-byte uncompressed G1 point `S`.
    pub fn s(&self) -> &[u8] {
        &self.0[32..]
    }

    /// Deprecated alias for [`h`](Self::h).
    #[deprecated(note = "use Signature::h")]
    pub fn h_as_ref(&self) -> &[u8] {
        self.h()
    }

    /// Deprecated alias for [`s`](Self::s).
    #[deprecated(note = "use Signature::s")]
    pub fn s_as_ref(&self) -> &[u8] {
        self.s()
    }

    /// Parse an SM9 signature from a fixed-size byte array.
    pub fn try_from_bytes(bytes: &SignatureBytes) -> Result<Self, Error> {
        Self::try_from_slice(bytes)
    }

    /// Parse an SM9 signature from a fixed-size byte array.
    ///
    /// Like the 0.4 method, this only checks the component lengths and does not
    /// validate the point encoding.
    #[deprecated(note = "use Signature::try_from_bytes")]
    pub fn from_bytes(bytes: &SignatureBytes) -> Option<Self> {
        Self::from_legacy_parts(&bytes[..32], &bytes[32..])
    }

    /// Parse an SM9 signature from a byte slice.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(Error::InvalidSignature);
        }
        Self::try_new(&bytes[..32], &bytes[32..])
    }

    /// Parse an SM9 signature from a byte slice.
    ///
    /// Like the 0.4 method, this only checks the byte length and does not
    /// validate the point encoding.
    #[deprecated(note = "use Signature::try_from_slice")]
    pub fn from_slice(bytes: &[u8]) -> signature::Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(signature::Error::new());
        }
        Self::from_legacy_parts(&bytes[..32], &bytes[32..]).ok_or_else(signature::Error::new)
    }

    /// Serialize the signature as bytes.
    pub fn to_bytes(&self) -> SignatureBytes {
        self.0
    }

    /// Convert the signature into a byte vector.
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Signature> for SignatureBytes {
    fn from(signature: Signature) -> SignatureBytes {
        signature.to_bytes()
    }
}

impl From<&Signature> for SignatureBytes {
    fn from(signature: &Signature) -> SignatureBytes {
        signature.to_bytes()
    }
}

impl TryFrom<SignatureBytes> for Signature {
    type Error = signature::Error;

    fn try_from(signature: SignatureBytes) -> signature::Result<Self> {
        Self::from_legacy_parts(&signature[..32], &signature[32..])
            .ok_or_else(signature::Error::new)
    }
}

impl TryFrom<&SignatureBytes> for Signature {
    type Error = signature::Error;

    fn try_from(signature: &SignatureBytes) -> signature::Result<Self> {
        Self::from_legacy_parts(&signature[..32], &signature[32..])
            .ok_or_else(signature::Error::new)
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> signature::Result<Self> {
        if bytes.len() != Signature::BYTE_SIZE {
            return Err(signature::Error::new());
        }
        Self::from_legacy_parts(&bytes[..32], &bytes[32..]).ok_or_else(signature::Error::new)
    }
}

// SM9 identity-based cryptographic algorithms
// Part 4: Key encapsulation mechanism and public key encryption algorithm
// 5.4 Auxiliary functions
// 5.4.2.2 Cryptographic function H1(): generate h1 in [1, n-1]
pub(crate) fn hash_1(z: &[u8]) -> Option<Fn> {
    hash(1, z)
}

// 5.4.2.3 Cryptographic function H2(): generate h2 in [1, n-1]
pub(crate) fn hash_2(z: &[u8]) -> Option<Fn> {
    hash(2, z)
}

fn hash(num: u8, z: &[u8]) -> Option<Fn> {
    const CT: [u8; 4] = [0, 0, 0, 1];
    let mut v = Vec::with_capacity(1 + z.len() + CT.len());
    v.push(num);
    v.extend_from_slice(z);
    v.extend_from_slice(&CT);

    // Step 3.1: Compute Ha1 = SM3(num || Z || ct).
    let mut ha = [0u8; 64];
    let ha1 = Sm3::digest(&v);
    ha[..32].copy_from_slice(&ha1[..]);

    // Step 3.2: ct++ (the last byte of ct is 0x01, so incrementing it gives 0x02).
    if let Some(last) = v.last_mut() {
        *last += 1;
    }
    let ha2 = Sm3::digest(&v);
    ha[32..].copy_from_slice(&ha2[..]);

    Fn::from_hash(&ha[..40])
}

// Cryptographic function H1(ID || hid, N): generate h1 in [1, n-1]
pub(crate) fn hash_1_with_hid(user_id: &[u8], hid: u8) -> Result<Fn, Error> {
    let mut z = Vec::with_capacity(user_id.len() + 1);
    z.extend_from_slice(user_id);
    z.push(hid);
    hash_1(&z).ok_or(Error::InvalidKey)
}

// SM9 identity-based cryptographic algorithms
// Part 3: Key exchange protocol
// 5.4.3 Key derivation function
pub(crate) fn kdf(z: &[u8], mut klen: usize) -> Result<Vec<u8>, Error> {
    if klen == 0 {
        return Err(Error::InvalidLength);
    }
    // Step 1: Initialize a 32-bit counter ct = 0x00000001.
    let mut ct: u32 = 1;
    let mut k = Vec::with_capacity(klen);
    // Step 2: For i = 1 to ceil(klen / v):
    while klen > 0 {
        // Step 2.1: Compute Hai = Hv(Z || ct).
        let mut v = Vec::with_capacity(z.len() + 4);
        v.extend_from_slice(z);
        v.extend_from_slice(&ct.to_be_bytes());
        let ha = Sm3::digest(&v);
        // Step 2.2: ct++.
        ct = ct.checked_add(1).ok_or(Error::InvalidLength)?;
        let len = klen.min(32);
        // Step 3/4: K = Ha1 || Ha2 || ...
        k.extend_from_slice(&ha[..len]);
        klen -= len;
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn test_hash1() {
        let user_id = b"Bob";
        let hid = SM9_HID_ENC;
        let mut z = Vec::<u8>::new();
        z.extend_from_slice(user_id);
        z.push(hid);
        let a = hash_1(z.as_slice()).unwrap();
        let ex = hex!("9CB1F628 8CE0E510 43CE7234 4582FFC3 01E0A812 A7F5F200 4B85547A 24B82716");
        assert_eq!(a.to_slice(), ex);
    }

    #[test]
    fn test_kdf() {
        // SM9 identity-based cryptographic algorithms
        // Part 5: Parameter definition
        // Annex C: Example of key encapsulation mechanism
        let r0 = hex!(
            "1EDEE2C3 F4659144 91DE44CE FB2CB434 AB02C308 D9DC5E20 67B4FED5 AAAC8A0F"
            "1C9B4C43 5ECA35AB 83BB7341 74C0F78F DE81A533 74AFF3B3 602BBC5E 37BE9A4C"
            "8EAB0CD6 D0C95A6B BB7051AC 848FDFB9 689E5E5C 486B1294 557189B3 38B53B1D"
            "78082BB4 0152DC35 AC774442 CC6408FF D68494D9 953D77BF 55E30E84 697F6674"
            "5AAF5223 9E46B037 3B3168BA B75C32E0 48B5FAEB ABFA1F7F 9BA6B4C0 C90E65B0"
            "75F6A2D9 ED54C87C DDD2EAA7 87032320 205E7AC7 D7FEAA86 95AB2BF7 F5710861"
            "247C2034 CCF4A143 2DA1876D 023AD6D7 4FF1678F DA3AF37A 3D9F613C DE805798"
            "8B07151B AC93AF48 D78D86C2 6EA97F24 E2DACC84 104CCE87 91FE90BA 61B2049C"
            "AAC6AB38 EA07F996 6173FD9B BF34AAB5 8EE84CD3 777A9FD0 0BBCA1DC 09CF8696"
            "A1040465 BD723AE5 13C4BE3E F2CFDC08 8A935F0B 207DEED7 AAD5CE2F C37D4203"
            "4D874A4C E9B3B587 65B1252A 0880952B 4FF3C97E A1A4CFDC 67A0A007 2541A03D"
            "3924EABC 443B0503 510B93BB CD98EB70 E0192B82 1D14D69C CB2513A1 A7421EB7"
            "A018A035 E8FB61F2 71DE1C5B 3E781C63 508C113B 3EAC5378 05EAE164 D732FAD0"
            "56BEA27C 8624D506 4C9C278A 193D63F6 908EE558 DF5F5E07 21317FC6 E829C242 426F62"
        );
        let k = hex!("4FF5CF86 D2AD40C8 F4BAC98D 76ABDBDE 0C0E2F0A 829D3F91 1EF5B2BC E0695480");
        let d = kdf(&r0, 32).unwrap();
        assert_eq!(k, d.as_slice())
    }

    #[test]
    fn test_kdf_zero_length() {
        assert!(matches!(kdf(b"z", 0), Err(Error::InvalidLength)));
    }

    #[test]
    // test data follow "SM9 identity-based cryptographic algorithms"
    // Part 5: Parameter definition
    // Annex C: example of key encapsulation mechanism
    fn test_bob_private_key_parse_pem() {
        let a = UserPrivateKey::load_pem_file("bob_private_key.pem").unwrap();
        let de = a.to_g2().expect("UserPrivateKey error");
        let b = hex!(
            "94736ACD 2C8C8796 CC4785E9 38301A13 9A059D35 37B64141 40B2D31E ECF41683"
            "115BAE85 F5D8BC6C 3DBD9E53 42979ACC CF3C2F4F 28420B1C B4F8C0B5 9A19B158"
            "7AA5E475 70DA7600 CD760A0C F7BEAF71 C447F384 4753FE74 FA7BA92C A7D3B55F"
            "27538A62 E7F7BFB5 1DCE0870 4796D94C 9D56734F 119EA447 32B50E31 CDEB75C1"
        );
        assert_eq!(de.to_slice(), b);
    }

    #[test]
    // test data follow "SM9 identity-based cryptographic algorithms"
    // Part 5: Parameter definition
    // Annex C: example of key encapsulation mechanism
    fn test_master_public_key_parse_pem() {
        let a = MasterPublicKey::load_pem_file("master_public_key.pem").unwrap();
        let pube = a.to_g1().expect("MasterPublicKey error");
        let b = hex!(
            "787ED7B8 A51F3AB8 4E0A6600 3F32DA5C 720B17EC A7137D39 ABC66E3C 80A892FF"
            "769DE617 91E5ADC4 B9FF85A3 1354900B 20287127 9A8C49DC 3F220F64 4C57A7B1"
        );
        assert_eq!(pube.to_slice(), b);
    }

    #[test]
    // test data follow "SM9 identity-based cryptographic algorithms"
    // Part 5: Parameter definition
    // Annex C: example of key encapsulation mechanism
    fn test_master_private_key_parse_pem() {
        let a = MasterPrivateKey::load_pem_file("master_private_key.pem")
            .expect("MasterPrivateKey load_pem_file error!");
        assert_eq!(
            &a.to_bytes()[..],
            &hex!("0001EDEE 3778F441 F8DEA3D9 FA0ACC4E 07EE36C9 3F9A0861 8AF4AD85 CEDE1C22")[..]
        )
    }

    #[test]
    // test data follow "SM9 identity-based cryptographic algorithms"
    // Part 5: Parameter definition
    // Annex A: Example of digital signature algorithm
    fn test_master_signature_private_key() {
        let a = MasterPrivateKey::load_pem_file("master_signature_private_key.pem")
            .expect("MasterPrivateKey load_pem_file error!");
        assert_eq!(
            &a.to_bytes()[..],
            &hex!("000130E7 8459D785 45CB54C5 87E02CF4 80CE0B66 340F319F 348A1D5B 1F2DC5F4")[..]
        )
    }

    #[test]
    // test data follow "SM9 identity-based cryptographic algorithms"
    // Part 5: Parameter definition
    // Annex A: Example of digital signature algorithm
    fn test_master_signature_public_key() {
        let a = MasterSignaturePublicKey::load_pem_file("master_signature_public_key.pem")
            .expect("MasterSignaturePublicKey load_pem_file error!");
        let pub_s = a.to_g2().expect("MasterSignaturePublicKey error");
        let b = hex!(
            "9F64080B 3084F733 E48AFF4B 41B56501 1CE0711C 5E392CFB 0AB1B679 1B94C408"
            "29DBA116 152D1F78 6CE843ED 24A3B573 414D2177 386A92DD 8F14D656 96EA5E32"
            "69850938 ABEA0112 B57329F4 47E3A0CB AD3E2FDB 1A77F335 E89E1408 D0EF1C25"
            "41E00A53 DDA532DA 1A7CE027 B7A46F74 1006E85F 5CDFF073 0E75C05F B4E3216D"
        );
        assert_eq!(pub_s.to_slice(), b);
    }

    #[test]
    // test data follow "SM9 identity-based cryptographic algorithms"
    // Part 5: Parameter definition
    // Annex A: Example of digital signature algorithm
    fn test_alice_signature_private_key() {
        let a = UserSignaturePrivateKey::load_pem_file("alice_signature_private_key.pem")
            .expect("UserSignaturePrivateKey load_pem_file error!");
        let pub_s = a.to_g1().expect("UserSignaturePrivateKey error");
        let b = hex!(
            "A5702F05 CF131530 5E2D6EB6 4B0DEB92 3DB1A0BC F0CAFF90 523AC875 4AA69820"
            "78559A84 4411F982 5C109F5E E3F52D72 0DD01785 392A727B B1556952 B2B013D3"
        );
        assert_eq!(pub_s.to_slice(), b);
    }

    #[test]
    fn test_encapsulate_key() {
        let mpk = MasterPublicKey::load_pem_file("master_public_key.pem")
            .expect("read master_public_key.pem error");
        let upk = UserPrivateKey::load_pem_file("bob_private_key.pem")
            .expect("read bob_private_key.pem error");
        let (ek, ss1) = mpk.encapsulate(b"Bob", 64).expect("encapsulate error");
        let ss2 = upk.decapsulate(b"Bob", &ek, 64).expect("decapsulate error");
        // The SharedSecret should be equal
        assert_eq!(ss1.as_bytes(), ss2.as_bytes());
        assert_eq!(ss1.len(), 64);
    }
}

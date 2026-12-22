//! SM9 key types, key generation and PEM/DER encoding.

use core::fmt;
use sec1::der::{
    self, Decode, DecodeValue, Document, Encode, EncodeValue, Header, Length, Reader, Sequence,
    Writer,
    asn1::OctetStringRef,
    pem::{LineEnding, PemLabel},
};
use sm9_core::{G1, G2, Group};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Fn, SM9_HID_ENC, SM9_HID_SIGN, hash_1_with_hid};

const VERSION: u8 = 1;

/// ASN.1 DER structure used for all SM9 keys:
/// `SEQUENCE { version INTEGER (1), key OCTET STRING }`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
struct KeyDocument<'a> {
    key: &'a [u8],
}

impl<'a> DecodeValue<'a> for KeyDocument<'a> {
    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> der::Result<Self> {
        reader.read_nested(header.length, |reader| {
            if u8::decode(reader)? != VERSION {
                return Err(der::Tag::Integer.value_error());
            }
            let key = OctetStringRef::decode(reader)?.as_bytes();
            Ok(KeyDocument { key })
        })
    }
}

impl EncodeValue for KeyDocument<'_> {
    fn value_len(&self) -> der::Result<Length> {
        VERSION.encoded_len()? + OctetStringRef::new(self.key)?.encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        VERSION.encode(writer)?;
        OctetStringRef::new(self.key)?.encode(writer)
    }
}

impl<'a> Sequence<'a> for KeyDocument<'a> {}

fn encode_key_document(bytes: &[u8]) -> der::Result<Document> {
    Document::encode_msg(&KeyDocument { key: bytes })
}

/// Serialization and PEM/DER encoding for SM9 keys.
pub trait EncodeKey: Sized {
    /// PEM label used by the default new-style PEM helpers.
    ///
    /// Built-in key types return their standard label. This default exists so that
    /// 0.4 implementations of this trait keep compiling; override it if you want
    /// the default `to_pem`, `save_pem_file` or `from_der` implementations for a
    /// custom type.
    #[doc(hidden)]
    fn pem_label() -> &'static str {
        ""
    }

    /// Encode the key as an ASN.1 DER document.
    #[allow(deprecated)]
    fn to_der(&self) -> Result<Vec<u8>, Error> {
        let doc = self.to_key_der()?;
        Ok(doc.to_vec())
    }

    /// Decode a key from an ASN.1 DER document.
    fn from_der(der: &[u8]) -> Result<Self, Error> {
        let doc = Document::try_from(der)?;
        let pem = doc.to_pem(Self::pem_label(), LineEnding::LF)?;
        Self::parse_pem(&pem)
    }

    /// Encode the key as a PEM string with LF line endings.
    #[allow(deprecated)]
    fn to_pem(&self) -> Result<String, Error> {
        let doc = self.to_key_der()?;
        Ok(doc.to_pem(Self::pem_label(), LineEnding::LF)?)
    }

    /// Decode a key from a PEM string.
    #[allow(deprecated)]
    fn parse_pem(pem: &str) -> Result<Self, Error> {
        Self::from_pem(pem).map_err(Into::into)
    }

    /// Save the key to a PEM file.
    #[allow(deprecated)]
    fn save_pem_file(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        let doc = self.to_key_der()?;
        doc.write_pem_file(path, Self::pem_label(), LineEnding::LF)?;
        Ok(())
    }

    /// Load a key from a PEM file.
    #[allow(deprecated)]
    fn load_pem_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::read_pem_file(path).map_err(Into::into)
    }

    /// Deprecated 0.4 method; use [`save_pem_file`](Self::save_pem_file).
    #[deprecated(note = "use EncodeKey::save_pem_file")]
    #[allow(deprecated)]
    fn write_pem_file(
        &self,
        path: impl AsRef<Path>,
        label: &'static str,
        line_ending: LineEnding,
    ) -> der::Result<()> {
        let doc = self.to_key_der()?;
        doc.write_pem_file(path, label, line_ending)
    }

    /// Deprecated 0.4 method; use [`to_der`](Self::to_der).
    #[deprecated(note = "use EncodeKey::to_der")]
    fn to_key_der(&self) -> der::Result<Document>;

    /// Deprecated 0.4 method; use [`parse_pem`](Self::parse_pem).
    #[deprecated(note = "use EncodeKey::parse_pem")]
    fn from_pem(pem: &str) -> der::Result<Self>;

    /// Deprecated 0.4 method; use [`load_pem_file`](Self::load_pem_file).
    #[deprecated(note = "use EncodeKey::load_pem_file")]
    fn read_pem_file(path: impl AsRef<Path>) -> der::Result<Self>;
}

fn legacy_encoding_error() -> der::Error {
    der::Error::new(der::ErrorKind::Failed, Length::ZERO)
}

macro_rules! impl_encode_key {
    ($name:ident, $label:literal) => {
        impl $name {
            fn from_legacy_key_bytes(bytes: &[u8]) -> der::Result<Self> {
                Self::from_bytes(bytes).map_err(|_| legacy_encoding_error())
            }
        }
        impl_encode_key!(@impl $name, $label);
    };
    ($name:ident, $label:literal, raw_vec) => {
        impl $name {
            fn from_legacy_key_bytes(bytes: &[u8]) -> der::Result<Self> {
                Ok(Self(bytes.to_vec()))
            }
        }
        impl_encode_key!(@impl $name, $label);
    };
    (@impl $name:ident, $label:literal) => {
        #[allow(deprecated)]
        impl EncodeKey for $name {
            fn pem_label() -> &'static str {
                $label
            }

            fn to_der(&self) -> Result<Vec<u8>, Error> {
                let bytes = self.0.to_vec();
                Ok(encode_key_document(&bytes)?.to_vec())
            }

            fn from_der(der: &[u8]) -> Result<Self, Error> {
                let doc = Document::try_from(der)?;
                let key: KeyDocument<'_> = doc.decode_msg()?;
                Self::from_bytes(key.key)
            }

            fn to_pem(&self) -> Result<String, Error> {
                let bytes = self.0.to_vec();
                let doc = encode_key_document(&bytes)?;
                Ok(doc.to_pem($label, LineEnding::LF)?)
            }

            fn parse_pem(pem: &str) -> Result<Self, Error> {
                let (label, doc) = Document::from_pem(pem)?;
                if label != $label {
                    return Err(Error::InvalidKey);
                }
                let key: KeyDocument<'_> = doc.decode_msg()?;
                Self::from_bytes(key.key)
            }

            fn save_pem_file(&self, path: impl AsRef<Path>) -> Result<(), Error> {
                let bytes = self.0.to_vec();
                let doc = encode_key_document(&bytes)?;
                doc.write_pem_file(path, $label, LineEnding::LF)?;
                Ok(())
            }

            fn load_pem_file(path: impl AsRef<Path>) -> Result<Self, Error> {
                let (label, doc) = Document::read_pem_file(path)?;
                if label != $label {
                    return Err(Error::InvalidKey);
                }
                let key: KeyDocument<'_> = doc.decode_msg()?;
                Self::from_bytes(key.key)
            }

            fn to_key_der(&self) -> der::Result<Document> {
                let bytes = self.0.to_vec();
                encode_key_document(&bytes)
            }

            fn from_pem(pem: &str) -> der::Result<Self> {
                let (label, doc) = Document::from_pem(pem)
                    .map(|(label, doc)| (label.to_owned(), doc))?;
                <Self as PemLabel>::validate_pem_label(&label)?;
                let key: KeyDocument<'_> = doc.decode_msg()?;
                Self::from_legacy_key_bytes(key.key)
            }

            fn read_pem_file(path: impl AsRef<Path>) -> der::Result<Self> {
                let (label, doc) = Document::read_pem_file(path)?;
                <Self as PemLabel>::validate_pem_label(&label)?;
                let key: KeyDocument<'_> = doc.decode_msg()?;
                Self::from_legacy_key_bytes(key.key)
            }
        }

        impl PemLabel for $name {
            const PEM_LABEL: &'static str = $label;
        }
    };
}

macro_rules! impl_secret_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

/// Decode a G1 point from compressed (33 bytes), uncompressed (65 bytes) or
/// raw x||y (64 bytes) encoding.
pub(crate) fn parse_g1(bytes: &[u8]) -> Result<G1, Error> {
    let point = match bytes.len() {
        33 if bytes[0] == 2 || bytes[0] == 3 => G1::from_compressed(bytes),
        64 => G1::from_slice(bytes),
        65 => G1::from_uncompressed(bytes),
        _ => return Err(Error::InvalidKey),
    };
    point.map_err(|_| Error::InvalidKey)
}

/// Decode a G2 point from compressed (65 bytes), uncompressed (129 bytes) or
/// raw x||y (128 bytes) encoding.
pub(crate) fn parse_g2(bytes: &[u8]) -> Result<G2, Error> {
    let point = match bytes.len() {
        65 if bytes[0] == 2 || bytes[0] == 3 => G2::from_compressed(bytes),
        128 => G2::from_slice(bytes),
        129 => G2::from_uncompressed(bytes),
        _ => return Err(Error::InvalidKey),
    };
    point.map_err(|_| Error::InvalidKey)
}

/// SM9 master private key (the key generation centre's secret scalar).
///
/// GM/T 0044 uses separate master keys for encryption and signatures; generate a
/// dedicated `MasterPrivateKey` for each role. Use [`master_public_key`](Self::master_public_key)
/// and [`user_private_key`](Self::user_private_key) for encryption, or
/// [`master_signature_public_key`](Self::master_signature_public_key) and
/// [`user_signature_private_key`](Self::user_signature_private_key) for signatures.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct MasterPrivateKey([u8; 32]);

impl_secret_debug!(MasterPrivateKey);

impl MasterPrivateKey {
    /// Generate a random master private key using the operating system RNG.
    pub fn generate() -> Self {
        Self::generate_with_rng(&mut rand::rng())
    }

    /// Generate a random master private key using the supplied RNG.
    pub fn generate_with_rng<R: rand::RngCore + rand::CryptoRng + ?Sized>(rng: &mut R) -> Self {
        loop {
            let key = Fn::random(rng);
            if !key.is_zero() {
                return Self(key.to_slice());
            }
        }
    }

    /// Create a master private key from a 32-byte big-endian scalar.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 32 {
            return Err(Error::InvalidKey);
        }
        let key = Fn::from_slice(bytes).ok_or(Error::InvalidKey)?;
        if key.is_zero() {
            return Err(Error::InvalidKey);
        }
        Ok(Self(key.to_slice()))
    }

    /// Construct a master private key without checking for the zero scalar.
    ///
    /// Used only by the deprecated 0.4 `Sm9` file helper, which did not reject
    /// the zero scalar.
    pub(crate) fn from_scalar_unchecked(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Return the 32-byte big-endian scalar. The buffer is zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0)
    }

    /// Derive the master public key for encryption (`P_pub-e` in G1).
    pub fn master_public_key(&self) -> Result<MasterPublicKey, Error> {
        let ke = self.scalar()?;
        Ok(MasterPublicKey((G1::one() * ke).to_compressed().to_vec()))
    }

    /// Derive the encryption private key (`d_e` in G2) for `user_id`.
    pub fn user_private_key(&self, user_id: &[u8]) -> Result<UserPrivateKey, Error> {
        let ke = self.scalar()?;
        let h1 = hash_1_with_hid(user_id, SM9_HID_ENC)?;
        let t1 = h1 + ke;
        let t2 = ke * t1.inverse().ok_or(Error::InvalidKey)?;
        let de = G2::one() * t2;
        Ok(UserPrivateKey(de.to_compressed().to_vec()))
    }

    /// Derive the master public key for signatures (`P_pub-s` in G2).
    pub fn master_signature_public_key(&self) -> Result<MasterSignaturePublicKey, Error> {
        let ks = self.scalar()?;
        Ok(MasterSignaturePublicKey(
            (G2::one() * ks).to_compressed().to_vec(),
        ))
    }

    /// Derive the signature private key (`d_s` in G1) for `user_id`.
    pub fn user_signature_private_key(
        &self,
        user_id: &[u8],
    ) -> Result<UserSignaturePrivateKey, Error> {
        let ks = self.scalar()?;
        let h1 = hash_1_with_hid(user_id, SM9_HID_SIGN)?;
        let t1 = h1 + ks;
        let t2 = ks * t1.inverse().ok_or(Error::InvalidKey)?;
        let ds = G1::one() * t2;
        Ok(UserSignaturePrivateKey(ds.to_compressed().to_vec()))
    }

    fn scalar(&self) -> Result<Fn, Error> {
        let scalar = Fn::from_slice(&self.0).ok_or(Error::InvalidKey)?;
        if scalar.is_zero() {
            Err(Error::InvalidKey)
        } else {
            Ok(scalar)
        }
    }
}

impl_encode_key!(MasterPrivateKey, "SM9 MASTER PRIVATE KEY");

/// SM9 master public key for encryption (a point in G1).
#[derive(Clone, Debug, Default, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct MasterPublicKey(Vec<u8>);

impl MasterPublicKey {
    /// Parse a key from compressed, uncompressed or raw G1 point encoding.
    /// The key is stored in compressed form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(parse_g1(bytes)?.to_compressed().to_vec()))
    }

    /// The canonical compressed encoding of the key (33 bytes).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn to_g1(&self) -> Result<G1, Error> {
        G1::from_compressed(&self.0).map_err(|_| Error::InvalidKey)
    }
}

impl_encode_key!(MasterPublicKey, "SM9 MASTER PUBLIC KEY", raw_vec);

/// SM9 encryption private key of a user (a point in G2).
#[derive(Clone, Default, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct UserPrivateKey(Vec<u8>);

impl_secret_debug!(UserPrivateKey);

impl UserPrivateKey {
    /// Parse a key from compressed, uncompressed or raw G2 point encoding.
    /// The key is stored in compressed form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(parse_g2(bytes)?.to_compressed().to_vec()))
    }

    /// Return the encoded private key bytes (65-byte compressed G2 point).
    /// The buffer is zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.clone())
    }

    pub(crate) fn to_g2(&self) -> Result<G2, Error> {
        G2::from_compressed(&self.0).map_err(|_| Error::InvalidKey)
    }
}

impl_encode_key!(UserPrivateKey, "SM9 USER PRIVATE KEY", raw_vec);

/// SM9 master public key for signatures (a point in G2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MasterSignaturePublicKey(Vec<u8>);

impl MasterSignaturePublicKey {
    /// Parse a key from compressed, uncompressed or raw G2 point encoding.
    /// The key is stored in compressed form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(parse_g2(bytes)?.to_compressed().to_vec()))
    }

    /// The canonical compressed encoding of the key (65 bytes).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn to_g2(&self) -> Result<G2, Error> {
        G2::from_compressed(&self.0).map_err(|_| Error::InvalidKey)
    }
}

impl_encode_key!(MasterSignaturePublicKey, "SM9 MASTER SIGNATURE PUBLIC KEY");

/// SM9 signature private key of a user (a point in G1).
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct UserSignaturePrivateKey(Vec<u8>);

impl_secret_debug!(UserSignaturePrivateKey);

impl UserSignaturePrivateKey {
    /// Parse a key from compressed, uncompressed or raw G1 point encoding.
    /// The key is stored in compressed form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(parse_g1(bytes)?.to_compressed().to_vec()))
    }

    /// Return the encoded private key bytes (33-byte compressed G1 point).
    /// The buffer is zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.clone())
    }

    pub(crate) fn to_g1(&self) -> Result<G1, Error> {
        G1::from_compressed(&self.0).map_err(|_| Error::InvalidKey)
    }
}

impl_encode_key!(UserSignaturePrivateKey, "SM9 USER SIGNATURE PRIVATE KEY");

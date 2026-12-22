# sm9

**Pure Rust implementation of the SM9 identity-based cryptographic algorithms defined in the
Chinese national standard GM/T 0044-2016.**

[![CI](https://github.com/John-Yu/SM9/actions/workflows/rust.yml/badge.svg)](https://github.com/John-Yu/SM9/actions/workflows/rust.yml)
[![crates.io](https://img.shields.io/crates/v/sm9.svg)](https://crates.io/crates/sm9)
[![docs.rs](https://docs.rs/sm9/badge.svg)](https://docs.rs/sm9)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

## Highlights

- **Complete SM9 toolkit**: digital signature (GM/T 0044.2), key exchange (GM/T 0044.3),
  key encapsulation and public-key encryption (GM/T 0044.4), and key generation by the central
  authority. Group arithmetic and pairings are provided by [`sm9_core`](https://crates.io/crates/sm9_core).
- **Typed, object-oriented API**: keys are values ([`MasterPrivateKey`], [`MasterPublicKey`],
  [`UserPrivateKey`], [`MasterSignaturePublicKey`], [`UserSignaturePrivateKey`], [`SigningKey`],
  [`VerifyingKey`]); operations are methods on those values.
- **Fallible API**: cryptographic operations and key parsing return `Result<T, sm9::Error>`;
  malformed keys, ciphertexts and signatures are reported as errors instead of panics.
- **Backward compatible**: the 0.4 API (`Sm9`, the old key exchange and KEM traits, the original
  `Signature` helpers, and the original PEM/DER methods) is still available behind deprecated
  wrappers that delegate to the typed API.
- **Secure defaults**: randomized operations use the operating system RNG by default, and every
  operation has a `*_with_rng` variant that accepts a caller-supplied `CryptoRng`. Private keys and
  shared secrets are zeroized on drop.
- **PEM/DER key encoding**: all five key types implement [`EncodeKey`] and use the same ASN.1 DER
  layout as earlier releases, so existing key files keep working.
- **`signature` crate interoperability**: [`SigningKey`] implements `signature::Signer` and
  [`VerifyingKey`] implements `signature::Verifier`.
- **`#![forbid(unsafe_code)]`**: all code in this crate is safe Rust.

> **Warning**
>
> This implementation has never been independently audited. **Use at your own risk.**

## Installation

```toml
[dependencies]
sm9 = "0.5"
```

## Quick start

### Key generation, encryption and key encapsulation

The key generation centre (KGC) holds a [`MasterPrivateKey`]. Its public key and the users'
private keys are derived from it. Anyone who knows the master public key and a user's identity
string can encrypt to that user; only the user's private key can decrypt.

```rust
use sm9::{EncodeKey, MasterPrivateKey, MasterPublicKey, UserPrivateKey};

// The KGC creates a master key pair and derives a private key for each identity.
let master = MasterPrivateKey::generate();
let master_public = master.master_public_key().unwrap();
let bob_private = master.user_private_key(b"Bob").unwrap();

// Public-key encryption.
let message = b"Chinese IBE standard";
let ciphertext = master_public.encrypt(b"Bob", message).unwrap();
let plaintext = bob_private.decrypt(b"Bob", &ciphertext).unwrap();
assert_eq!(plaintext, message);

// Key encapsulation mechanism (KEM).
let (encapsulated_key, secret_a) = master_public.encapsulate(b"Bob", 32).unwrap();
let secret_b = bob_private.decapsulate(b"Bob", &encapsulated_key, 32).unwrap();
assert_eq!(secret_a.as_bytes(), secret_b.as_bytes());

// Keys can be serialized as PEM and parsed back.
let pem = master_public.to_pem().unwrap();
let master_public = MasterPublicKey::parse_pem(&pem).unwrap();
let bob_private = UserPrivateKey::parse_pem(&bob_private.to_pem().unwrap()).unwrap();
assert_eq!(
    master_public
        .encrypt(b"Bob", message)
        .and_then(|c| bob_private.decrypt(b"Bob", &c))
        .unwrap(),
    message
);
```

### Digital signature

For signatures the KGC uses a separate master key pair: [`MasterSignaturePublicKey`] in G2 and
per-user [`UserSignaturePrivateKey`] values in G1. Generate a dedicated [`MasterPrivateKey`] for
signatures rather than reusing the encryption master key.

```rust
use sm9::{MasterPrivateKey, SigningKey, VerifyingKey};

let master = MasterPrivateKey::generate();
let master_public = master.master_signature_public_key().unwrap();
let alice_private = master.user_signature_private_key(b"Alice").unwrap();

// Direct API.
let signature = alice_private.sign(&master_public, b"message").unwrap();
assert!(master_public.verify(b"Alice", b"message", &signature));
assert!(!master_public.verify(b"Bob", b"message", &signature));

// `SigningKey` / `VerifyingKey` bind the keys and the signer identity once.
let signing_key = SigningKey::new(&alice_private, &master_public);
let verifying_key = VerifyingKey::new(b"Alice", &master_public).unwrap();
let signature = signing_key.sign(b"message").unwrap();
assert!(verifying_key.verify(b"message", &signature));
```

An encoded signature is 97 bytes: a 32-byte `h` followed by `S`, the 65-byte uncompressed G1
encoding of a curve point.

### Key exchange

```rust
use sm9::{KeyExchanger, MasterPrivateKey};

let master = MasterPrivateKey::generate();
let master_public = master.master_public_key().unwrap();
let alice_private = master.user_private_key(b"Alice").unwrap();
let bob_private = master.user_private_key(b"Bob").unwrap();

let mut alice = KeyExchanger::initiator(b"Alice", &alice_private, &master_public).unwrap();
let mut bob = KeyExchanger::responder(b"Bob", &bob_private, &master_public).unwrap();

// Exchange ephemeral keys.
let ra = alice.generate_ephemeral_key(b"Bob").unwrap();
let rb = bob.generate_ephemeral_key(b"Alice").unwrap();

// Both sides derive the same 16-byte shared secret.
let sk_a = alice.derive_shared_secret(&rb).unwrap();
let sk_b = bob.derive_shared_secret(&ra).unwrap();
assert_eq!(sk_a.as_bytes(), sk_b.as_bytes());

// Optional key confirmation: B sends S_B to A, A sends S_A to B.
let sb = bob.confirmable_secret().unwrap();
assert!(alice.confirm(&sb).unwrap());
let sa = alice.confirmable_secret().unwrap();
assert!(bob.confirm(&sa).unwrap());
```

## API overview

| Task | Types and methods |
| :-- | :-- |
| KGC key generation | [`MasterPrivateKey::generate`], [`master_public_key`], [`user_private_key`], [`master_signature_public_key`], [`user_signature_private_key`] |
| Encryption | [`MasterPublicKey::encrypt`], [`UserPrivateKey::decrypt`] |
| Key encapsulation | [`MasterPublicKey::encapsulate`], [`UserPrivateKey::decapsulate`], [`EncapsulatedKey`], [`SharedSecret`] |
| Signing | [`UserSignaturePrivateKey::sign`], [`SigningKey`] |
| Verification | [`MasterSignaturePublicKey::verify`], [`VerifyingKey`] |
| Key exchange | [`KeyExchanger::initiator`], [`KeyExchanger::responder`], [`derive_shared_secret`], [`EphemeralKey`], [`ConfirmableSecret`] |
| Key encoding | [`EncodeKey`]: `to_pem`, `parse_pem`, `to_der`, `from_der`, `save_pem_file`, `load_pem_file` |

All randomized methods have an explicit `*_with_rng` counterpart that takes a
`rand::RngCore + rand::CryptoRng` source.

## Key encoding

All keys are encoded as an ASN.1 DER document `SEQUENCE { version INTEGER (1), key OCTET STRING }`
wrapped in PEM with a key-type-specific label:

| Type | PEM label | Key bytes |
| :-- | :-- | :-- |
| `MasterPrivateKey` | `SM9 MASTER PRIVATE KEY` | 32-byte big-endian scalar |
| `MasterPublicKey` | `SM9 MASTER PUBLIC KEY` | 33-byte compressed G1 point |
| `UserPrivateKey` | `SM9 USER PRIVATE KEY` | 65-byte compressed G2 point |
| `MasterSignaturePublicKey` | `SM9 MASTER SIGNATURE PUBLIC KEY` | 65-byte compressed G2 point |
| `UserSignaturePrivateKey` | `SM9 USER SIGNATURE PRIVATE KEY` | 33-byte compressed G1 point |

`from_bytes`, `from_der` and `parse_pem` accept compressed, uncompressed and raw point encodings
for public keys and user private keys, and store them in canonical compressed form. The
generated PEM files in the repository root are the GM/T 0044.5 Annex A-D test-vector keys used
by the integration tests.

## Migrating from 0.4

Version 0.5 introduces the typed API above. Existing 0.4 code keeps compiling: the old `Sm9::*`
helpers, key exchange names, KEM traits, `Signature` helpers and `EncodeKey` methods are retained as
deprecated wrappers that delegate to the typed implementation. Deprecated items will be removed in a
future release.

| 0.4 | 0.5 |
| :-- | :-- |
| `Sm9::encrypt(path, id, msg)` / `Sm9::encrypt2(pem, id, msg)` | `MasterPublicKey::load_pem_file(path)?.encrypt(id, msg)` |
| `Sm9::decrypt(path, id, ct)` / `Sm9::decrypt2(pem, id, ct)` | `UserPrivateKey::load_pem_file(path)?.decrypt(id, &ct)` |
| `Sm9::sign(pk_path, sk_path, msg)` / `Sm9::sign2(pk_pem, sk_pem, msg)` | `UserSignaturePrivateKey::load_pem_file(sk_path)?.sign(&mpk, msg)` |
| `Sm9::verify(pk_path, id, msg, sig)` / `Sm9::verify2(...)` | `MasterSignaturePublicKey::load_pem_file(pk_path)?.verify(id, msg, &sig)` |
| `Sm9::generate_*_to_pem(...)` | `MasterPrivateKey::generate()`, key derivation methods, then `EncodeKey::save_pem_file` |
| `KeyExchanger::new(id, key, mpk, true/false)` | `KeyExchanger::initiator(id, key, mpk)` / `KeyExchanger::responder(id, key, mpk)` |
| `KeyExchanger::generate_shared_secret(&EphemeralSecret)` | `KeyExchanger::derive_shared_secret(&EphemeralKey)` |
| `ComfirmableSecret`, `comfirm`, `generate_ephemeral_secret`, `generate_comfirmable_secret` | `ConfirmableSecret`, `confirm`, `generate_ephemeral_key`, `confirmable_secret` |
| `Encapsulator` / `Decapsulator` traits, `Sm9EncappedKey` (returned the raw pairing value `w`) | `MasterPublicKey::encapsulate` / `UserPrivateKey::decapsulate`, `EncapsulatedKey`, `SharedSecret` (return the standard KDF output `K`) |
| `Signature::new` -> `Option`, `Signature::from_bytes` -> `Option` | `Signature::try_new` -> `Result`, `Signature::try_from_bytes` -> `Result` |
| `Signature::from_slice` -> `signature::Result`, `TryFrom` -> `signature::Error` | `Signature::try_from_slice` -> `Result<_, sm9::Error>` |
| `h_as_ref` / `s_as_ref` | `h` / `s` |
| `EncodeKey::to_key_der` | `EncodeKey::to_der` |
| `EncodeKey::write_pem_file(path, label, line_ending)` | `EncodeKey::save_pem_file(path)` |
| `EncodeKey::read_pem_file(path)` | `EncodeKey::load_pem_file(path)` |
| `EncodeKey::from_pem(pem)` | `EncodeKey::parse_pem(pem)` |

All 0.4 public items are retained as deprecated wrappers with their original signatures, including
the `EncodeKey` methods, `exchanging::Secret<N>`, the concrete key-exchange secret aliases and the old
`exchanging::Error` type; existing `EncodeKey` implementations also keep compiling. The new methods
return `Result<_, sm9::Error>` and use the new types, so existing 0.4 code compiles with deprecation
warnings.

Dependency note: `sm9` 0.5 uses `signature` 3.0, `sm3` 0.5 and `hmac` 0.13. Code that names
`signature` 2.x types or traits directly (for example the `signature::Error` returned by the old
`Signature::from_slice`) should update its `signature` dependency to 3.0. The new `Signature::try_*`
methods return `Result<_, sm9::Error>` and do not require a direct `signature` dependency.

## Security notes

- Private keys, `ConfirmableSecret` values and `SharedSecret` values are zeroized on drop.
- Decryption checks the HMAC-SM3 tag with a constant-time comparison and fails with
  [`Error::DecryptionFailed`] on mismatch.
- Randomized operations reject zero scalars and repeat the standard's rejection loops when
  required.
- The `*_with_rng` methods require a `rand::CryptoRng`; callers are responsible for supplying a
  cryptographically secure generator.
- The crate forbids `unsafe` code, but field and group arithmetic in `sm9_core` is not hardened
  against all side-channel attacks, and the implementation has not been independently audited.

## Testing

```sh
cargo test
```

The test suite checks the GM/T 0044.5 Annex A-D vectors (signature, key exchange, key
encapsulation and public-key encryption), exercises key encoding and error paths, and covers the
`SigningKey` / `VerifyingKey` wrappers and the deprecated 0.4 compatibility API.

## Requirements

The crate uses Rust Edition 2024, so it needs Rust 1.85 or newer. Some dependency versions
resolved by Cargo may require a more recent toolchain.

## License

Licensed under either of

* [MIT license](http://opensource.org/licenses/MIT)
* [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)

at your option.

Copyright 2023 - 2025 [John-Yu](https://github.com/John-Yu).

### Authors

* [John-Yu](https://github.com/John-Yu)

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

[`MasterPrivateKey`]: https://docs.rs/sm9/latest/sm9/struct.MasterPrivateKey.html
[`MasterPublicKey`]: https://docs.rs/sm9/latest/sm9/struct.MasterPublicKey.html
[`UserPrivateKey`]: https://docs.rs/sm9/latest/sm9/struct.UserPrivateKey.html
[`MasterSignaturePublicKey`]: https://docs.rs/sm9/latest/sm9/struct.MasterSignaturePublicKey.html
[`UserSignaturePrivateKey`]: https://docs.rs/sm9/latest/sm9/struct.UserSignaturePrivateKey.html
[`SigningKey`]: https://docs.rs/sm9/latest/sm9/struct.SigningKey.html
[`VerifyingKey`]: https://docs.rs/sm9/latest/sm9/struct.VerifyingKey.html
[`KeyExchanger`]: https://docs.rs/sm9/latest/sm9/struct.KeyExchanger.html
[`EncapsulatedKey`]: https://docs.rs/sm9/latest/sm9/struct.EncapsulatedKey.html
[`SharedSecret`]: https://docs.rs/sm9/latest/sm9/struct.SharedSecret.html
[`EphemeralKey`]: https://docs.rs/sm9/latest/sm9/struct.EphemeralKey.html
[`ConfirmableSecret`]: https://docs.rs/sm9/latest/sm9/struct.ConfirmableSecret.html
[`EncodeKey`]: https://docs.rs/sm9/latest/sm9/trait.EncodeKey.html
[`MasterPrivateKey::generate`]: https://docs.rs/sm9/latest/sm9/struct.MasterPrivateKey.html#method.generate
[`master_public_key`]: https://docs.rs/sm9/latest/sm9/struct.MasterPrivateKey.html#method.master_public_key
[`user_private_key`]: https://docs.rs/sm9/latest/sm9/struct.MasterPrivateKey.html#method.user_private_key
[`master_signature_public_key`]: https://docs.rs/sm9/latest/sm9/struct.MasterPrivateKey.html#method.master_signature_public_key
[`user_signature_private_key`]: https://docs.rs/sm9/latest/sm9/struct.MasterPrivateKey.html#method.user_signature_private_key
[`MasterPublicKey::encrypt`]: https://docs.rs/sm9/latest/sm9/struct.MasterPublicKey.html#method.encrypt
[`UserPrivateKey::decrypt`]: https://docs.rs/sm9/latest/sm9/struct.UserPrivateKey.html#method.decrypt
[`MasterPublicKey::encapsulate`]: https://docs.rs/sm9/latest/sm9/struct.MasterPublicKey.html#method.encapsulate
[`UserPrivateKey::decapsulate`]: https://docs.rs/sm9/latest/sm9/struct.UserPrivateKey.html#method.decapsulate
[`UserSignaturePrivateKey::sign`]: https://docs.rs/sm9/latest/sm9/struct.UserSignaturePrivateKey.html#method.sign
[`MasterSignaturePublicKey::verify`]: https://docs.rs/sm9/latest/sm9/struct.MasterSignaturePublicKey.html#method.verify
[`KeyExchanger::initiator`]: https://docs.rs/sm9/latest/sm9/struct.KeyExchanger.html#method.initiator
[`KeyExchanger::responder`]: https://docs.rs/sm9/latest/sm9/struct.KeyExchanger.html#method.responder
[`derive_shared_secret`]: https://docs.rs/sm9/latest/sm9/struct.KeyExchanger.html#method.derive_shared_secret
[`Error::DecryptionFailed`]: https://docs.rs/sm9/latest/sm9/enum.Error.html#variant.DecryptionFailed
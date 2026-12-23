//! aph-core re-exports `ed25519_dalek` and `p256`, the two crypto crates whose types its public API
//! takes and returns. These cells prove the re-exported names ARE those types: a caller that builds a
//! key through `aph_core::ed25519_dalek` or `aph_core::p256` passes it to `crypto::did_key` and gets the
//! same key back, with no dependency row of its own on either crate. If a re-export ever named a
//! different major than the one the API was built with, these cells would stop compiling.

/// A fixed Ed25519 seed. Any 32 bytes are a valid seed.
const ED25519_SEED: [u8; 32] = [7u8; 32];

/// A fixed P-256 scalar: 1 followed by zeros, read big-endian, is a valid nonzero scalar below the order.
const P256_SCALAR: [u8; 32] = {
  let mut scalar = [0u8; 32];
  scalar[31] = 1;
  scalar
};

#[test]
fn the_ed25519_reexport_is_the_key_type_did_key_takes_and_returns() {
  let signing = aph_core::ed25519_dalek::SigningKey::from_bytes(&ED25519_SEED);
  let verifying: aph_core::ed25519_dalek::VerifyingKey = signing.verifying_key();
  let did = aph_core::crypto::did_key::encode_ed25519(&verifying);
  match aph_core::crypto::did_key::decode(&did) {
    std::result::Result::Ok(aph_core::crypto::did_key::DecodedDidKey::Ed25519(decoded)) => {
      assert_eq!(*decoded, verifying, "did:key must round-trip the re-exported Ed25519 key");
    }
    other => panic!("expected an Ed25519 did:key, got {other:?}"),
  }
}

#[test]
fn the_p256_reexport_is_the_key_type_did_key_takes() {
  let signing = match aph_core::p256::ecdsa::SigningKey::from_slice(&P256_SCALAR) {
    std::result::Result::Ok(key) => key,
    std::result::Result::Err(error) => panic!("a fixed valid scalar must build a P-256 key: {error:?}"),
  };
  let verifying: &aph_core::p256::ecdsa::VerifyingKey = signing.verifying_key();
  let did = aph_core::crypto::did_key::encode_p256(verifying);
  match aph_core::crypto::did_key::decode(&did) {
    std::result::Result::Ok(aph_core::crypto::did_key::DecodedDidKey::P256(point)) => {
      let back = match aph_core::p256::ecdsa::VerifyingKey::from_sec1_bytes(&point) {
        std::result::Result::Ok(key) => key,
        std::result::Result::Err(error) => panic!("the decoded point must parse as a P-256 key: {error:?}"),
      };
      assert_eq!(&back, verifying, "did:key must round-trip the re-exported P-256 key");
    }
    other => panic!("expected a P-256 did:key, got {other:?}"),
  }
}

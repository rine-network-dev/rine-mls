//! Known-answer tests for the two curve25519-dalek primitives rine's MLS core
//! persists and exchanges: Ed25519 (leaf signatures) and X25519 (the X-Wing
//! classical half). Before this file nothing pinned an Ed25519 or X25519 output,
//! so a dalek bump could change a key or a signature and every suite would
//! still read green.
//!
//! Vectors: RFC 8032 section 7.1 tests 1-3, RFC 7748 section 5.2 and section
//! 6.1. The small-order and non-canonical rows are outputs recorded from a
//! build on curve25519-dalek 4.1.3 (master before RUSTSEC-2026-0620) that the
//! 5.1.0 build reproduced byte for byte.

mod common;

use common::weak_keys::{weak_key, WEAK_KEYS};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use mls_rs_core::crypto::{CipherSuite, CipherSuiteProvider, CryptoProvider, SignaturePublicKey};
use rine_mls_core::RineCryptoProvider;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

fn bytes32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

/// `(secret seed, public key, message, signature)`, RFC 8032 section 7.1.
const ED25519: [(&str, &str, &str, &str); 3] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

#[test]
fn test_ed25519_when_given_the_rfc_8032_vectors_derives_the_key_and_signs_and_verifies_exactly() {
    let provider = RineCryptoProvider
        .cipher_suite_provider(CipherSuite::new(0xF057))
        .expect("rine suite");

    for (seed, public, message, signature) in ED25519 {
        let signing = SigningKey::from_bytes(&bytes32(seed));
        let message = hex::decode(message).expect("hex");

        assert_eq!(hex::encode(signing.verifying_key().to_bytes()), public);
        assert_eq!(hex::encode(signing.sign(&message).to_bytes()), signature);

        let key = SignaturePublicKey::from(hex::decode(public).expect("hex"));
        let signature = hex::decode(signature).expect("hex");
        provider
            .verify(&key, &signature, &message)
            .expect("the provider verifies the RFC signature");
    }
}

#[test]
fn test_x25519_when_given_the_rfc_7748_section_5_2_vectors_returns_the_listed_outputs() {
    for (scalar, u, out) in [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ] {
        assert_eq!(hex::encode(x25519(bytes32(scalar), bytes32(u))), out);
    }
}

#[test]
fn test_x25519_when_alice_and_bob_exchange_per_rfc_7748_section_6_1_they_agree_on_k() {
    let (a, b) = (
        bytes32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
        bytes32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
    );
    let (k_a, k_b) = (
        x25519(a, X25519_BASEPOINT_BYTES),
        x25519(b, X25519_BASEPOINT_BYTES),
    );
    let shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    assert_eq!(
        hex::encode(k_a),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        hex::encode(k_b),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
    assert_eq!(hex::encode(x25519(a, k_b)), shared);
    assert_eq!(hex::encode(x25519(b, k_a)), shared);
}

#[test]
fn test_x25519_when_the_point_is_small_order_or_non_canonical_returns_the_recorded_output() {
    let k = [0x5a; 32];
    let field_prime_with_low_byte = |low: u8| {
        let mut u = [0xff; 32];
        u[0] = low;
        u[31] = 0x7f;
        u
    };
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut high_bit_set = [9u8; 32];
    high_bit_set[31] |= 0x80;

    // u = 0, 1, an order-8 point and p itself: all-zero output, as RFC 7748
    // section 6.1 says of a small-order input.
    let order_8 = bytes32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    for u in [[0u8; 32], one, order_8, field_prime_with_low_byte(0xed)] {
        assert_eq!(x25519(k, u), [0u8; 32], "u = {}", hex::encode(u));
    }

    // The high bit of u is ignored (RFC 7748 section 5), and u = p + 9 reduces.
    assert_eq!(
        hex::encode(x25519(k, high_bit_set)),
        "c03826ec22fdc248ec100f1fd667a5e3922453efab983d216307834866b6123d"
    );
    assert_eq!(
        hex::encode(x25519(k, field_prime_with_low_byte(0xf6))),
        "b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c"
    );
}

#[test]
fn test_ed25519_when_the_public_key_is_small_order_dalek_decodes_it_and_calls_it_weak() {
    for (name, hex_key) in WEAK_KEYS {
        let key = VerifyingKey::from_bytes(&weak_key(hex_key)).expect(name);

        assert!(key.is_weak(), "{name}");
    }
}

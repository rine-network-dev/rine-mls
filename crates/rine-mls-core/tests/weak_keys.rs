//! Small-order Ed25519 keys are refused wherever rine's MLS core admits or
//! checks a signature key: the allowed set, the KeyPackage an Add is built
//! from, and signature verification itself. A legitimate key behaves as before.

mod common;

use common::member::{allowing, group_id, Member, SUITE};
use common::weak_keys::{weak_key, WEAK_KEYS};
use ed25519_dalek::{Signer, SigningKey};
use mls_rs_core::crypto::{CipherSuite, CipherSuiteProvider, CryptoProvider, SignaturePublicKey};
use rine_mls_core::{
    key_package_signature_key, AllowedIdentities, LeafUpdateFault, RineCryptoError,
    RineCryptoProvider, RineMlsError, RineMlsErrorCode,
};

fn provider() -> impl CipherSuiteProvider<Error = RineCryptoError> {
    RineCryptoProvider
        .cipher_suite_provider(CipherSuite::new(SUITE.id()))
        .expect("rine suite")
}

fn assert_weak_leaf_key(error: &RineMlsError, agent_id: &[u8]) {
    assert!(
        matches!(error, RineMlsError::LeafUpdate(LeafUpdateFault::WeakLeafKey { agent_id: id }) if id == agent_id),
        "got {error:?}"
    );
    assert_eq!(error.code(), RineMlsErrorCode::WeakLeafKey);
}

#[test]
fn test_allowed_insert_when_the_leaf_key_is_small_order_is_refused_with_a_typed_error() {
    for (name, hex_key) in WEAK_KEYS {
        let key = weak_key(hex_key);
        let allowed = AllowedIdentities::new();

        let error = allowed
            .insert(b"mallory", &key, 0)
            .expect_err(&format!("{name} is a small-order key"));

        assert_weak_leaf_key(&error, b"mallory");
        assert!(!allowed.contains(b"mallory", &key), "{name} was admitted");
    }
}

#[test]
fn test_allowed_insert_when_the_leaf_key_is_legitimate_is_admitted() {
    let key = SigningKey::from_bytes(&[7u8; 32])
        .verifying_key()
        .to_bytes();
    let allowed = AllowedIdentities::new();

    allowed.insert(b"alice", &key, 0).expect("a legitimate key");

    assert!(allowed.contains(b"alice", &key));
}

#[test]
fn test_key_package_when_its_leaf_key_is_small_order_is_refused_before_an_add_is_built() {
    let alice = Member::new("alice", 1);
    let bob = Member::new("bob", 2);
    let allowed = allowing(&[&alice, &bob]);
    let (mut group, _) = alice
        .open(&allowed)
        .create_group(&group_id(0x40))
        .expect("create");
    let key_package = bob.open(&allowed).generate_key_package().expect("kp");
    let leaf_key = key_package_signature_key(&key_package).expect("leaf key");
    let at = key_package
        .windows(leaf_key.len())
        .position(|window| window == leaf_key)
        .expect("the leaf key sits in the KeyPackage once");

    for (name, hex_key) in WEAK_KEYS {
        let mut forged = key_package.clone();
        forged[at..at + 32].copy_from_slice(&weak_key(hex_key));

        let error = key_package_signature_key(&forged)
            .expect_err(&format!("{name}: the claim check reads the key"));
        assert_weak_leaf_key(&error, b"bob");

        let error = group
            .add_member(&forged)
            .expect_err(&format!("{name}: an Add must not be built"));
        assert_weak_leaf_key(&error, b"bob");
    }

    group.add_member(&key_package).expect("the genuine one");
}

#[test]
fn test_verify_when_the_public_key_is_small_order_the_trivial_forgery_is_refused() {
    let suite = provider();
    let message = b"any message at all";

    for (name, hex_key) in WEAK_KEYS {
        let key = SignaturePublicKey::from(weak_key(hex_key).to_vec());
        // `R = identity, s = 0` and `R = A, s = 0`: the forgeries a non-strict
        // verifier accepts under some of these keys.
        for r in [weak_key(WEAK_KEYS[0].1), weak_key(hex_key)] {
            let mut forged = [0u8; 64];
            forged[..32].copy_from_slice(&r);

            let error = suite
                .verify(&key, &forged, message)
                .expect_err(&format!("{name} must not verify a forgery"));

            assert!(
                matches!(error, RineCryptoError::WeakSignatureKey),
                "{error:?}"
            );
        }
    }
}

#[test]
fn test_verify_when_the_key_and_signature_are_legitimate_it_still_passes_and_tampering_fails() {
    let suite = provider();
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let key = SignaturePublicKey::from(signing.verifying_key().to_bytes().to_vec());
    let signature = signing.sign(b"msg").to_bytes();

    suite.verify(&key, &signature, b"msg").expect("genuine");

    let wrong_message = suite.verify(&key, &signature, b"other");
    assert!(matches!(
        wrong_message,
        Err(RineCryptoError::InvalidSignature)
    ));

    let mut high_bit = signature;
    high_bit[63] |= 0x80;
    let non_canonical = suite.verify(&key, &high_bit, b"msg");
    assert!(matches!(
        non_canonical,
        Err(RineCryptoError::InvalidSignature)
    ));

    let short_key = SignaturePublicKey::from(key[..31].to_vec());
    let malformed = suite.verify(&short_key, &signature, b"msg");
    assert!(matches!(
        malformed,
        Err(RineCryptoError::InvalidSignatureKey)
    ));
}

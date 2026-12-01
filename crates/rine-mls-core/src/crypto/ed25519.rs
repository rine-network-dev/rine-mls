//! Strict Ed25519 verification and the weak-key test, in one place.
//!
//! The signature provider mls-rs ships verifies with `Verifier::verify`, which
//! accepts a signature under a small-order public key for any message
//! (`R = identity, s = 0` is a valid "signature" under the identity key, and under
//! the other small-order points too). Every signature rine's MLS core checks goes
//! through [`verify_strict`] instead, which dalek defines to reject a small-order
//! key or `R`, so a weak key can neither forge nor, if it ever got seated, sign
//! deniably. [`is_weak_public_key`] is the admission-side check for the same set
//! of keys.

use ed25519_dalek::{Signature, VerifyingKey};

use super::error::RineCryptoError;

/// Whether `public_key` is a 32-byte encoding of a small-order Ed25519 point:
/// the identity, the order-2 and order-4 points, the order-8 points, and their
/// non-canonical encodings. Bytes that are not an Ed25519 point at all are not
/// weak in this sense: no signature verifies under them.
pub(crate) fn is_weak_public_key(public_key: &[u8]) -> bool {
    VerifyingKey::try_from(public_key).is_ok_and(|key| key.is_weak())
}

pub(super) fn verify_strict(
    public_key: &[u8],
    signature: &[u8],
    data: &[u8],
) -> Result<(), RineCryptoError> {
    let key =
        VerifyingKey::try_from(public_key).map_err(|_| RineCryptoError::InvalidSignatureKey)?;

    if key.is_weak() {
        return Err(RineCryptoError::WeakSignatureKey);
    }

    let signature =
        Signature::from_slice(signature).map_err(|_| RineCryptoError::InvalidSignature)?;

    key.verify_strict(data, &signature)
        .map_err(|_| RineCryptoError::InvalidSignature)
}

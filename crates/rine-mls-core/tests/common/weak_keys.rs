//! The small-order Ed25519 public keys: every point whose order divides the
//! cofactor, in the encodings a forger would choose. Each one verifies the
//! trivial "signature" `R = A, s = 0` (or `R = identity, s = 0`) for any message
//! under a non-strict verifier, so none may be admitted as a leaf key.

/// `(name, 32-byte encoding)`.
pub const WEAK_KEYS: [(&str, &str); 6] = [
    // y = 1: the identity, order 1.
    (
        "identity",
        "0100000000000000000000000000000000000000000000000000000000000000",
    ),
    // y = p - 1: order 2.
    (
        "minus_one",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
    // y = 0: order 4, x even.
    (
        "zero",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
    // y = 0, sign bit set: order 4, x odd.
    (
        "zero_negative_x",
        "0000000000000000000000000000000000000000000000000000000000000080",
    ),
    // One of the order-8 points.
    (
        "order_8",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ),
    // y = p + 1: the identity again, written non-canonically.
    (
        "identity_non_canonical",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
];

pub fn weak_key(hex_key: &str) -> [u8; 32] {
    hex::decode(hex_key)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

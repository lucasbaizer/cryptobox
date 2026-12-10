mod binary;
mod ecdsa;
mod field;
mod okp;
mod prime;

use num_bigint::BigUint;
use wasm_bindgen::prelude::*;

/// Affine point coordinates, each a big-endian integer with no fixed width.
#[wasm_bindgen]
pub struct AffinePoint {
    x: Vec<u8>,
    y: Vec<u8>,
}

#[wasm_bindgen]
impl AffinePoint {
    #[wasm_bindgen(getter)]
    pub fn x(&self) -> Vec<u8> {
        self.x.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn y(&self) -> Vec<u8> {
        self.y.clone()
    }
}

fn point(x: BigUint, y: BigUint) -> AffinePoint {
    AffinePoint {
        x: x.to_bytes_be(),
        y: y.to_bytes_be(),
    }
}

/// ECDSA `(r, s)`, each a big-endian integer with no fixed width.
#[wasm_bindgen]
pub struct EcdsaSignature {
    r: Vec<u8>,
    s: Vec<u8>,
}

#[wasm_bindgen]
impl EcdsaSignature {
    #[wasm_bindgen(getter)]
    pub fn r(&self) -> Vec<u8> {
        self.r.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn s(&self) -> Vec<u8> {
        self.s.clone()
    }
}

fn signature(r: BigUint, s: BigUint) -> EcdsaSignature {
    EcdsaSignature {
        r: r.to_bytes_be(),
        s: s.to_bytes_be(),
    }
}

/// Multiply the generator of a binary curve. Integers are unsigned big-endian.
/// `poly` is the reduction polynomial, including the x^m term.
#[wasm_bindgen]
pub fn binary_multiply_g(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    scalar: &[u8],
) -> Result<AffinePoint, JsError> {
    let (x, y) = binary::multiply_g(poly, a, b, gx, gy, order, scalar)?;
    Ok(point(x, y))
}

#[wasm_bindgen]
pub fn binary_on_curve(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    x: &[u8],
    y: &[u8],
) -> Result<bool, JsError> {
    binary::on_curve(poly, a, b, x, y)
}

/// SEC1 encoding of a binary-curve point. Integers are unsigned big-endian.
#[wasm_bindgen]
pub fn binary_encode(
    poly: &[u8],
    x: &[u8],
    y: &[u8],
    compressed: bool,
) -> Result<Vec<u8>, JsError> {
    binary::encode(poly, x, y, compressed)
}

/// Decode a SEC1 binary-curve point to affine coordinates.
#[wasm_bindgen]
pub fn binary_decode(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    encoded: &[u8],
) -> Result<AffinePoint, JsError> {
    let (x, y) = binary::decode(poly, a, b, encoded)?;
    Ok(point(x, y))
}

/// Multiply the generator of a short-Weierstrass prime-field curve.
/// Integers are unsigned big-endian. `modulus` is the field prime.
#[wasm_bindgen]
pub fn prime_multiply_g(
    modulus: &[u8],
    a: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    scalar: &[u8],
) -> Result<AffinePoint, JsError> {
    let (x, y) = prime::multiply_g(
        BigUint::from_bytes_be(modulus),
        BigUint::from_bytes_be(a),
        BigUint::from_bytes_be(gx),
        BigUint::from_bytes_be(gy),
        &BigUint::from_bytes_be(order),
        BigUint::from_bytes_be(scalar),
    )?;
    Ok(point(x, y))
}

#[wasm_bindgen]
pub fn prime_on_curve(
    modulus: &[u8],
    a: &[u8],
    b: &[u8],
    x: &[u8],
    y: &[u8],
) -> Result<bool, JsError> {
    prime::on_curve(
        BigUint::from_bytes_be(modulus),
        &BigUint::from_bytes_be(a),
        &BigUint::from_bytes_be(b),
        &BigUint::from_bytes_be(x),
        &BigUint::from_bytes_be(y),
    )
}

/// SEC1 encoding of a prime-field point. Integers are unsigned big-endian.
#[wasm_bindgen]
pub fn prime_encode(
    modulus: &[u8],
    x: &[u8],
    y: &[u8],
    compressed: bool,
) -> Result<Vec<u8>, JsError> {
    prime::encode(modulus, x, y, compressed)
}

/// Decode a SEC1 prime-field point to affine coordinates.
#[wasm_bindgen]
pub fn prime_decode(
    modulus: &[u8],
    a: &[u8],
    b: &[u8],
    encoded: &[u8],
) -> Result<AffinePoint, JsError> {
    let (x, y) = prime::decode(modulus, a, b, encoded)?;
    Ok(point(x, y))
}

/// Recover y from x. `y_odd` selects the root whose least significant bit is 1.
#[wasm_bindgen]
pub fn prime_decompress(
    modulus: &[u8],
    a: &[u8],
    b: &[u8],
    x: &[u8],
    y_odd: bool,
) -> Result<AffinePoint, JsError> {
    let (x, y) = prime::decompress(
        BigUint::from_bytes_be(modulus),
        &BigUint::from_bytes_be(a),
        &BigUint::from_bytes_be(b),
        &BigUint::from_bytes_be(x),
        y_odd,
    )?;
    Ok(point(x, y))
}

/// Verify an ECDSA signature on a prime-field curve. `hash` is the digest, not the message.
#[wasm_bindgen]
pub fn prime_ecdsa_verify(
    modulus: &[u8],
    a: &[u8],
    b: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    cofactor: &[u8],
    public_key: &[u8],
    hash: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<bool, JsError> {
    prime::ecdsa_verify(
        modulus, a, b, gx, gy, order, cofactor, public_key, hash, r, s,
    )
}

/// Verify an ECDSA signature on a binary curve. `hash` is the digest, not the message.
#[wasm_bindgen]
pub fn binary_ecdsa_verify(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    cofactor: &[u8],
    public_key: &[u8],
    hash: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<bool, JsError> {
    binary::ecdsa_verify(poly, a, b, gx, gy, order, cofactor, public_key, hash, r, s)
}

/// Sign with an explicit nonce on a prime-field curve. `hash` is the digest, not the message.
#[wasm_bindgen]
pub fn prime_ecdsa_sign(
    modulus: &[u8],
    a: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    private_d: &[u8],
    hash: &[u8],
    nonce_k: &[u8],
) -> Result<EcdsaSignature, JsError> {
    let (r, s) = prime::ecdsa_sign(modulus, a, gx, gy, order, private_d, hash, nonce_k)?;
    Ok(signature(r, s))
}

/// Sign with an explicit nonce on a binary curve. `hash` is the digest, not the message.
#[wasm_bindgen]
pub fn binary_ecdsa_sign(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    private_d: &[u8],
    hash: &[u8],
    nonce_k: &[u8],
) -> Result<EcdsaSignature, JsError> {
    let (r, s) = binary::ecdsa_sign(poly, a, b, gx, gy, order, private_d, hash, nonce_k)?;
    Ok(signature(r, s))
}

#[wasm_bindgen]
pub fn ed25519_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    okp::ed25519_public(seed)
}

#[wasm_bindgen]
pub fn x25519_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    okp::x25519_public(seed)
}

#[wasm_bindgen]
pub fn ed448_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    okp::ed448_public(seed)
}

#[wasm_bindgen]
pub fn x448_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    okp::x448_public(seed)
}

/// ECDH on a prime-field curve. Returns the fixed-width x coordinate of `scalar * public_key`.
#[wasm_bindgen]
pub fn prime_ecdh(
    modulus: &[u8],
    a: &[u8],
    b: &[u8],
    order: &[u8],
    public_key: &[u8],
    scalar: &[u8],
) -> Result<Vec<u8>, JsError> {
    prime::ecdh(modulus, a, b, order, public_key, scalar)
}

/// ECDH on a binary curve. Returns the fixed-width x coordinate of `scalar * public_key`.
#[wasm_bindgen]
pub fn binary_ecdh(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    order: &[u8],
    public_key: &[u8],
    scalar: &[u8],
) -> Result<Vec<u8>, JsError> {
    binary::ecdh(poly, a, b, order, public_key, scalar)
}

/// X25519 Diffie-Hellman. `scalar` is the 32-byte private key and `peer` is the 32-byte public key.
#[wasm_bindgen]
pub fn x25519(scalar: &[u8], peer: &[u8]) -> Result<Vec<u8>, JsError> {
    okp::x25519(scalar, peer)
}

/// X448 Diffie-Hellman. `scalar` is the 56-byte private key and `peer` is the 56-byte public key.
#[wasm_bindgen]
pub fn x448(scalar: &[u8], peer: &[u8]) -> Result<Vec<u8>, JsError> {
    okp::x448(scalar, peer)
}

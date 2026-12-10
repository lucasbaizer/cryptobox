use num_bigint::{BigInt, BigUint};
use wasm_bindgen::JsError;

pub struct Challenge {
    pub u1: BigUint,
    pub u2: BigUint,
    pub r: BigUint,
    pub n: BigUint,
}

/// `s` is outside `1..n-1`, or not invertible, when this returns `Ok(None)`.
pub fn challenge(
    order: &[u8],
    hash: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<Option<Challenge>, JsError> {
    let n = BigUint::from_bytes_be(order);
    if n.bits() < 2 {
        return Err(JsError::new("Curve order is too small."));
    }
    let r_int = BigUint::from_bytes_be(r);
    let s_int = BigUint::from_bytes_be(s);
    if r_int.bits() == 0 || s_int.bits() == 0 || r_int >= n || s_int >= n {
        return Ok(None);
    }
    let Some(w) = inv_mod(&s_int, &n) else {
        return Ok(None);
    };
    let e = digest_to_int(hash, &n);
    Ok(Some(Challenge {
        u1: (&e * &w) % &n,
        u2: (&r_int * &w) % &n,
        r: r_int,
        n,
    }))
}

/// `r = (kG).x mod n` and `s = k^{-1}(e + r d) mod n`.
/// `s` stays the raw residue. A zero `r` or `s` asks the caller to try another nonce.
pub(crate) fn signature_scalars(
    n: &BigUint,
    x_coord: &BigUint,
    private_key: &BigUint,
    nonce: &BigUint,
    hash: &[u8],
) -> Result<(BigUint, BigUint), JsError> {
    let r = x_coord % n;
    if r.bits() == 0 {
        return Err(JsError::new("ECDSA nonce must be retried."));
    }
    let Some(k_inv) = inv_mod(nonce, n) else {
        return Err(JsError::new("ECDSA nonce must be retried."));
    };
    let e = digest_to_int(hash, n);
    let s = (&k_inv * (&e + &r * private_key)) % n;
    if s.bits() == 0 {
        return Err(JsError::new("ECDSA nonce must be retried."));
    }
    Ok((r, s))
}

/// Leftmost `min(bit length of the digest, bit length of n)` bits, as an integer.
/// SEC1 and FIPS 186-5 both truncate a too-long digest from the left.
fn digest_to_int(hash: &[u8], n: &BigUint) -> BigUint {
    let hash_bits = hash.len().saturating_mul(8);
    let mut e = BigUint::from_bytes_be(hash);
    let n_bits = n.bits() as usize;
    if hash_bits > n_bits {
        e >>= (hash_bits - n_bits) as u32;
    }
    e
}

fn inv_mod(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    if modulus.bits() == 0 {
        return None;
    }
    let mut t = BigInt::from(0);
    let mut new_t = BigInt::from(1);
    let mut r = BigInt::from(modulus.clone());
    let mut new_r = BigInt::from(value % modulus);
    while new_r != BigInt::from(0) {
        let q = &r / &new_r;
        let next_t = &t - &q * &new_t;
        t = new_t;
        new_t = next_t;
        let next_r = &r - &q * &new_r;
        r = new_r;
        new_r = next_r;
    }
    if r != BigInt::from(1) {
        return None;
    }
    if t < BigInt::from(0) {
        t += BigInt::from(modulus.clone());
    }
    t.to_biguint()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverts_a_small_scalar() {
        let inv = inv_mod(&BigUint::from(3u32), &BigUint::from(11u32)).unwrap();
        assert_eq!(inv, BigUint::from(4u32));
    }

    #[test]
    fn inverts_a_secp256k1_scalar() {
        let n = BigUint::parse_bytes(
            b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            16,
        )
        .unwrap();
        let value = BigUint::from(0x123456789abcdeu64);
        let inv = inv_mod(&value, &n).unwrap();
        assert_eq!((&value * &inv) % &n, BigUint::from(1u32));
    }

    #[test]
    fn keeps_the_leftmost_bits_of_a_long_digest() {
        let n = BigUint::from(0x1ffffu32);
        let e = digest_to_int(&[0xff, 0x00, 0x11], &n);
        assert_eq!(e, BigUint::from(0x1fe00u32));
    }
}

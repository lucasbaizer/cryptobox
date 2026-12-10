use num_bigint::BigUint;
use std::ops::ShrAssign;
use wasm_bindgen::JsError;

use crate::field::PrimeField;

struct Jac {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl Jac {
    fn infinity() -> Self {
        Self {
            x: BigUint::from(0u32),
            y: BigUint::from(1u32),
            z: BigUint::from(0u32),
        }
    }

    fn affine(x: BigUint, y: BigUint) -> Self {
        Self {
            x,
            y,
            z: BigUint::from(1u32),
        }
    }

    fn is_inf(&self) -> bool {
        self.z.bits() == 0
    }

    fn double(&self, f: &PrimeField, a: &BigUint) -> Self {
        if self.is_inf() || self.y.bits() == 0 {
            return Self::infinity();
        }
        let xx = f.sq(&self.x);
        let yy = f.sq(&self.y);
        let yyyy = f.sq(&yy);
        let zz = f.sq(&self.z);
        let s = f.mul(
            &f.sub(&f.sq(&f.add(&self.x, &yy)), &f.add(&xx, &yyyy)),
            &BigUint::from(2u32),
        );
        let m = f.add(&f.mul(&xx, &BigUint::from(3u32)), &f.mul(a, &f.sq(&zz)));
        let x3 = f.sub(&f.sq(&m), &f.mul(&s, &BigUint::from(2u32)));
        let y3 = f.sub(
            &f.mul(&m, &f.sub(&s, &x3)),
            &f.mul(&yyyy, &BigUint::from(8u32)),
        );
        let z3 = f.sub(&f.sq(&f.add(&self.y, &self.z)), &f.add(&yy, &zz));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(&self, other: &Self, f: &PrimeField, a: &BigUint) -> Self {
        if self.is_inf() {
            return other.clone_point();
        }
        if other.is_inf() {
            return self.clone_point();
        }
        let z1z1 = f.sq(&self.z);
        let z2z2 = f.sq(&other.z);
        let u1 = f.mul(&self.x, &z2z2);
        let u2 = f.mul(&other.x, &z1z1);
        let s1 = f.mul(&self.y, &f.mul(&other.z, &z2z2));
        let s2 = f.mul(&other.y, &f.mul(&self.z, &z1z1));
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        if h.bits() == 0 {
            return if r.bits() == 0 {
                self.double(f, a)
            } else {
                Self::infinity()
            };
        }
        let hh = f.sq(&h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&u1, &hh);
        let x3 = f.sub(&f.sub(&f.sq(&r), &hhh), &f.mul(&v, &BigUint::from(2u32)));
        let y3 = f.sub(&f.mul(&r, &f.sub(&v, &x3)), &f.mul(&s1, &hhh));
        let z3 = f.mul(&f.mul(&self.z, &other.z), &h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn clone_point(&self) -> Self {
        Self {
            x: self.x.clone(),
            y: self.y.clone(),
            z: self.z.clone(),
        }
    }

    fn to_affine(&self, f: &PrimeField) -> Result<(BigUint, BigUint), JsError> {
        if self.is_inf() {
            return Err(JsError::new(
                "Scalar multiplication produced the point at infinity.",
            ));
        }
        let inv_z = f.inv(&self.z)?;
        let inv_z2 = f.sq(&inv_z);
        let x = f.mul(&self.x, &inv_z2);
        let y = f.mul(&self.y, &f.mul(&inv_z2, &inv_z));
        Ok((x, y))
    }

    fn scale(&self, mut k: BigUint, f: &PrimeField, a: &BigUint) -> Self {
        let mut acc = Self::infinity();
        let mut base = self.clone_point();
        while k.bits() > 0 {
            if k.bit(0) {
                acc = acc.add(&base, f, a);
            }
            base = base.double(f, a);
            k.shr_assign(1u32);
        }
        acc
    }

    /// `u1 * G + u2 * Q` in one double-and-add.
    fn shamir(g: &Self, u1: &BigUint, q: &Self, u2: &BigUint, f: &PrimeField, a: &BigUint) -> Self {
        let sum = g.add(q, f, a);
        let bits = u1.bits().max(u2.bits());
        let mut acc = Self::infinity();
        for i in (0..bits).rev() {
            acc = acc.double(f, a);
            let on_g = u1.bit(i);
            let on_q = u2.bit(i);
            if on_g && on_q {
                acc = acc.add(&sum, f, a);
            } else if on_g {
                acc = acc.add(g, f, a);
            } else if on_q {
                acc = acc.add(q, f, a);
            }
        }
        acc
    }
}

pub fn multiply_g(
    p: BigUint,
    a: BigUint,
    gx: BigUint,
    gy: BigUint,
    n: &BigUint,
    mut k: BigUint,
) -> Result<(BigUint, BigUint), JsError> {
    if k.bits() == 0 || &k >= n {
        return Err(JsError::new("EC scalar is outside 1..n-1."));
    }
    let f = PrimeField::new(p)?;
    let mut r = Jac::infinity();
    let mut base = Jac::affine(f.red(&gx), f.red(&gy));
    while k.bits() > 0 {
        if k.bit(0) {
            r = r.add(&base, &f, &a);
        }
        base = base.double(&f, &a);
        k.shr_assign(1u32);
    }
    r.to_affine(&f)
}

pub fn on_curve(
    p: BigUint,
    a: &BigUint,
    b: &BigUint,
    x: &BigUint,
    y: &BigUint,
) -> Result<bool, JsError> {
    let f = PrimeField::new(p)?;
    if x >= &f.p || y >= &f.p {
        return Ok(false);
    }
    let left = f.sq(y);
    let right = f.add(&f.mul(&f.add(&f.sq(x), a), x), b);
    Ok(left == right)
}

pub fn decompress(
    p: BigUint,
    a: &BigUint,
    b: &BigUint,
    x: &BigUint,
    y_odd: bool,
) -> Result<(BigUint, BigUint), JsError> {
    let f = PrimeField::new(p)?;
    if x >= &f.p {
        return Err(JsError::new("Compressed x is not a field element."));
    }
    let rhs = f.add(&f.mul(&f.add(&f.sq(x), a), x), b);
    let mut y = f
        .sqrt(&rhs)
        .ok_or_else(|| JsError::new("Compressed point is not on the curve."))?;
    if y.bit(0) != y_odd {
        y = f.sub(&BigUint::from(0u32), &y);
    }
    Ok((x.clone(), y))
}

fn field_bytes(p: &BigUint) -> usize {
    (p.bits() as usize + 7) / 8
}

fn fe_bytes(n: &BigUint, len: usize) -> Result<Vec<u8>, JsError> {
    let raw = n.to_bytes_be();
    if raw.len() > len {
        return Err(JsError::new("Field element does not fit in the field."));
    }
    let mut out = vec![0u8; len];
    out[len - raw.len()..].copy_from_slice(&raw);
    Ok(out)
}

/// SEC1 point encoding. A compressed point uses the parity of y.
pub fn encode(modulus: &[u8], x: &[u8], y: &[u8], compressed: bool) -> Result<Vec<u8>, JsError> {
    let p = BigUint::from_bytes_be(modulus);
    let width = field_bytes(&p);
    let x = BigUint::from_bytes_be(x);
    let y = BigUint::from_bytes_be(y);
    let x_bytes = fe_bytes(&x, width)?;
    if !compressed {
        let mut out = Vec::with_capacity(1 + 2 * width);
        out.push(0x04);
        out.extend_from_slice(&x_bytes);
        out.extend(fe_bytes(&y, width)?);
        return Ok(out);
    }
    let mut out = Vec::with_capacity(1 + width);
    out.push(if y.bit(0) { 0x03 } else { 0x02 });
    out.extend_from_slice(&x_bytes);
    Ok(out)
}

/// Decode a SEC1 prime-field point. Compressed points recover y from its parity.
pub fn decode(
    modulus: &[u8],
    a: &[u8],
    b: &[u8],
    encoded: &[u8],
) -> Result<(BigUint, BigUint), JsError> {
    if encoded.is_empty() {
        return Err(JsError::new("Empty EC point."));
    }
    let p = BigUint::from_bytes_be(modulus);
    let width = field_bytes(&p);
    let pc = encoded[0];
    if pc == 0x04 {
        if encoded.len() != 1 + 2 * width {
            return Err(JsError::new("Uncompressed point has the wrong length."));
        }
        let x = BigUint::from_bytes_be(&encoded[1..1 + width]);
        let y = BigUint::from_bytes_be(&encoded[1 + width..]);
        if !on_curve(
            p,
            &BigUint::from_bytes_be(a),
            &BigUint::from_bytes_be(b),
            &x,
            &y,
        )? {
            return Err(JsError::new("Point is not on the curve."));
        }
        return Ok((x, y));
    }
    if pc != 0x02 && pc != 0x03 {
        return Err(JsError::new("Point prefix is not 0x02, 0x03, or 0x04."));
    }
    if encoded.len() != 1 + width {
        return Err(JsError::new("Compressed point has the wrong length."));
    }
    let x = BigUint::from_bytes_be(&encoded[1..]);
    decompress(
        p,
        &BigUint::from_bytes_be(a),
        &BigUint::from_bytes_be(b),
        &x,
        (pc & 1) == 1,
    )
}

/// SEC1 ECDSA verification. `public_key` is a SEC1 point. `hash` is the raw digest.
/// Returns false when `(r, s)` is out of range or the equation fails.
pub fn ecdsa_verify(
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
    let Some(challenge) = crate::ecdsa::challenge(order, hash, r, s)? else {
        return Ok(false);
    };
    let (qx, qy) = decode(modulus, a, b, public_key)?;
    let f = PrimeField::new(BigUint::from_bytes_be(modulus))?;
    let a_fe = f.red(&BigUint::from_bytes_be(a));
    let g = Jac::affine(
        f.red(&BigUint::from_bytes_be(gx)),
        f.red(&BigUint::from_bytes_be(gy)),
    );
    let q = Jac::affine(f.red(&qx), f.red(&qy));
    if BigUint::from_bytes_be(cofactor) != BigUint::from(1u32)
        && !q.scale(challenge.n.clone(), &f, &a_fe).is_inf()
    {
        return Err(JsError::new(
            "EC public key is not in the prime-order subgroup.",
        ));
    }
    let point = Jac::shamir(&g, &challenge.u1, &q, &challenge.u2, &f, &a_fe);
    if point.is_inf() {
        return Ok(false);
    }
    let (x, _) = point.to_affine(&f)?;
    Ok(x % challenge.n == challenge.r)
}

/// SEC1 ECDSA signing. `hash` is the raw digest and `nonce_k` is the per-message scalar.
/// A nonce that yields `r = 0` or `s = 0` returns an error the caller can retry.
pub fn ecdsa_sign(
    modulus: &[u8],
    a: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    private_d: &[u8],
    hash: &[u8],
    nonce_k: &[u8],
) -> Result<(BigUint, BigUint), JsError> {
    let n = BigUint::from_bytes_be(order);
    let d = BigUint::from_bytes_be(private_d);
    let k = BigUint::from_bytes_be(nonce_k);
    if d.bits() == 0 || &d >= &n || k.bits() == 0 || &k >= &n {
        return Err(JsError::new("EC scalar is outside 1..n-1."));
    }
    let f = PrimeField::new(BigUint::from_bytes_be(modulus))?;
    let a_fe = f.red(&BigUint::from_bytes_be(a));
    let g = Jac::affine(
        f.red(&BigUint::from_bytes_be(gx)),
        f.red(&BigUint::from_bytes_be(gy)),
    );
    let point = g.scale(k.clone(), &f, &a_fe);
    if point.is_inf() {
        return Err(JsError::new("ECDSA nonce must be retried."));
    }
    let (x, _) = point.to_affine(&f)?;
    crate::ecdsa::signature_scalars(&n, &x, &d, &k, hash)
}

/// SEC1 ECDH without the cofactor. Returns the fixed-width big-endian x coordinate of `d * Q`.
pub fn ecdh(
    modulus: &[u8],
    a: &[u8],
    b: &[u8],
    order: &[u8],
    public_key: &[u8],
    scalar: &[u8],
) -> Result<Vec<u8>, JsError> {
    let n = BigUint::from_bytes_be(order);
    let d = BigUint::from_bytes_be(scalar);
    if d.bits() == 0 || &d >= &n {
        return Err(JsError::new("EC scalar is outside 1..n-1."));
    }
    let (qx, qy) = decode(modulus, a, b, public_key)?;
    let f = PrimeField::new(BigUint::from_bytes_be(modulus))?;
    let a_fe = f.red(&BigUint::from_bytes_be(a));
    let point = Jac::affine(f.red(&qx), f.red(&qy)).scale(d, &f, &a_fe);
    if point.is_inf() {
        return Err(JsError::new("ECDH produced the point at infinity."));
    }
    let (x, _) = point.to_affine(&f)?;
    let width = ((f.p.bits() as usize) + 7) / 8;
    be_fixed(&x, width)
}

fn be_fixed(n: &BigUint, len: usize) -> Result<Vec<u8>, JsError> {
    let raw = n.to_bytes_be();
    if raw.len() > len {
        return Err(JsError::new("Field element does not fit in the field."));
    }
    let mut out = vec![0u8; len];
    out[len - raw.len()..].copy_from_slice(&raw);
    Ok(out)
}

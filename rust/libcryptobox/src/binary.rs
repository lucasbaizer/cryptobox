use num_bigint::BigUint;
use std::ops::{BitXorAssign, ShlAssign, ShrAssign};
use wasm_bindgen::JsError;

pub struct BinaryField {
    m: u64,
    poly: BigUint,
}

impl BinaryField {
    pub fn new(poly: BigUint) -> Result<Self, JsError> {
        let bits = poly.bits();
        if bits < 2 {
            return Err(JsError::new("Reduction polynomial is too small."));
        }
        Ok(Self { m: bits - 1, poly })
    }

    fn reduce(&self, mut x: BigUint) -> BigUint {
        while x.bits() > self.m {
            let shift = x.bits() - 1 - self.m;
            x ^= &self.poly << shift as u32;
        }
        x
    }

    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let mut x = a.clone();
        let mut y = b.clone();
        let mut r = BigUint::from(0u32);
        while y.bits() > 0 {
            if y.bit(0) {
                r.bitxor_assign(&x);
            }
            y.shr_assign(1u32);
            x.shl_assign(1u32);
            if x.bits() > self.m {
                x = self.reduce(x);
            }
        }
        self.reduce(r)
    }

    fn sqr(&self, a: &BigUint) -> BigUint {
        let mut s = BigUint::from(0u32);
        let mut x = a.clone();
        let mut i = 0u64;
        while x.bits() > 0 {
            if x.bit(0) {
                s.bitxor_assign(BigUint::from(1u32) << (i * 2) as u32);
            }
            x.shr_assign(1u32);
            i += 1;
        }
        self.reduce(s)
    }

    fn add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        a ^ b
    }

    fn inv(&self, a: &BigUint) -> Result<BigUint, JsError> {
        if a.bits() == 0 {
            return Err(JsError::new("Division by zero in the binary field."));
        }
        let mut r0 = self.poly.clone();
        let mut r1 = a.clone();
        let mut s0 = BigUint::from(0u32);
        let mut s1 = BigUint::from(1u32);
        while r1.bits() > 0 {
            let (q, r) = div_poly(&r0, &r1);
            r0 = r1;
            r1 = r;
            let next = &s0 ^ clmul(&q, &s1);
            s0 = s1;
            s1 = next;
        }
        if r0 != BigUint::from(1u32) {
            return Err(JsError::new("Binary field element is not invertible."));
        }
        Ok(self.reduce(s0))
    }

    /// Square root in a field of odd extension degree: a^(2^(m-1)).
    fn sqrt(&self, a: &BigUint) -> BigUint {
        let mut x = a.clone();
        for _ in 1..self.m {
            x = self.sqr(&x);
        }
        x
    }

    /// Half-trace for odd m. Solves z^2 + z = beta when Tr(beta) = 0.
    /// The other solution is this result plus 1.
    fn half_trace(&self, beta: &BigUint) -> BigUint {
        let mut h = BigUint::from(0u32);
        let mut x = beta.clone();
        let last = (self.m - 1) / 2;
        for _ in 0..=last {
            h ^= &x;
            x = self.sqr(&self.sqr(&x));
        }
        h
    }

    fn field_bytes(&self) -> usize {
        ((self.m as usize) + 7) / 8
    }

    fn fe_bytes(&self, n: &BigUint) -> Result<Vec<u8>, JsError> {
        let len = self.field_bytes();
        let raw = n.to_bytes_be();
        if raw.len() > len {
            return Err(JsError::new("Field element does not fit in the field."));
        }
        let mut out = vec![0u8; len];
        out[len - raw.len()..].copy_from_slice(&raw);
        Ok(out)
    }

    fn on_curve(&self, a: &BigUint, b: &BigUint, x: &BigUint, y: &BigUint) -> bool {
        if x.bits() > self.m || y.bits() > self.m {
            return false;
        }
        let left = self.add(&self.sqr(y), &self.mul(x, y));
        let x2 = self.sqr(x);
        let right = self.add(&self.add(&self.mul(&x2, x), &self.mul(a, &x2)), b);
        left == right
    }
}

fn clmul(a: &BigUint, b: &BigUint) -> BigUint {
    let mut x = a.clone();
    let mut y = b.clone();
    let mut r = BigUint::from(0u32);
    while y.bits() > 0 {
        if y.bit(0) {
            r.bitxor_assign(&x);
        }
        y.shr_assign(1u32);
        x.shl_assign(1u32);
    }
    r
}

fn div_poly(a: &BigUint, b: &BigUint) -> (BigUint, BigUint) {
    let mut q = BigUint::from(0u32);
    let mut r = a.clone();
    let db = b.bits() - 1;
    while r.bits() > db {
        let shift = r.bits() - 1 - db;
        q.bitxor_assign(BigUint::from(1u32) << shift as u32);
        r.bitxor_assign(b << shift as u32);
    }
    (q, r)
}

/// López-Dahab point. `(X : Y : Z)` is the affine point `(X/Z, Y/Z²)`.
/// `Z = 0` is the point at infinity, stored as `(1 : 0 : 0)`.
struct LdPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl LdPoint {
    fn infinity() -> Self {
        Self {
            x: BigUint::from(1u32),
            y: BigUint::from(0u32),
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

    fn clone_point(&self) -> Self {
        Self {
            x: self.x.clone(),
            y: self.y.clone(),
            z: self.z.clone(),
        }
    }

    fn double(&self, f: &BinaryField, a: &BigUint, b: &BigUint) -> Self {
        if self.is_inf() || self.x.bits() == 0 {
            return Self::infinity();
        }
        let x2 = f.sqr(&self.x);
        let z2 = f.sqr(&self.z);
        let z3 = f.mul(&x2, &z2);
        let d = f.mul(b, &f.sqr(&z2));
        let x3 = f.add(&f.sqr(&x2), &d);
        let y3 = f.add(
            &f.mul(&d, &z3),
            &f.mul(&x3, &f.add(&f.add(&f.mul(a, &z3), &f.sqr(&self.y)), &d)),
        );
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(&self, other: &Self, f: &BinaryField, a: &BigUint, b: &BigUint) -> Self {
        if self.is_inf() {
            return other.clone_point();
        }
        if other.is_inf() {
            return self.clone_point();
        }
        let a_sum = f.add(&f.mul(&self.x, &other.z), &f.mul(&other.x, &self.z));
        let b_sum = f.add(
            &f.mul(&self.y, &f.sqr(&other.z)),
            &f.mul(&other.y, &f.sqr(&self.z)),
        );
        if a_sum.bits() == 0 {
            return if b_sum.bits() == 0 {
                self.double(f, a, b)
            } else {
                Self::infinity()
            };
        }
        let c = f.mul(&self.z, &a_sum);
        let d = f.mul(&other.z, &c);
        let z3 = f.sqr(&d);
        let x3 = f.add(
            &f.add(&f.mul(&d, &f.add(&f.sqr(&a_sum), &b_sum)), &f.sqr(&b_sum)),
            &f.mul(a, &z3),
        );
        let e = f.mul(&c, &d);
        let g = f.add(&x3, &f.mul(&other.x, &e));
        let y3 = f.add(
            &f.add(&f.mul(&z3, &x3), &f.mul(&f.sqr(&e), &other.y)),
            &f.mul(&f.mul(&b_sum, &d), &g),
        );
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn to_affine(&self, f: &BinaryField) -> Result<(BigUint, BigUint), JsError> {
        if self.is_inf() {
            return Err(JsError::new(
                "Scalar multiplication produced the point at infinity.",
            ));
        }
        let inv_z = f.inv(&self.z)?;
        let x = f.mul(&self.x, &inv_z);
        let y = f.mul(&self.y, &f.sqr(&inv_z));
        Ok((x, y))
    }

    fn scale(&self, mut k: BigUint, f: &BinaryField, a: &BigUint, b: &BigUint) -> Self {
        let mut acc = Self::infinity();
        let mut base = self.clone_point();
        while k.bits() > 0 {
            if k.bit(0) {
                acc = acc.add(&base, f, a, b);
            }
            base = base.double(f, a, b);
            k.shr_assign(1u32);
        }
        acc
    }

    /// `u1 * G + u2 * Q` in one double-and-add.
    fn shamir(
        g: &Self,
        u1: &BigUint,
        q: &Self,
        u2: &BigUint,
        f: &BinaryField,
        a: &BigUint,
        b: &BigUint,
    ) -> Self {
        let sum = g.add(q, f, a, b);
        let bits = u1.bits().max(u2.bits());
        let mut acc = Self::infinity();
        for i in (0..bits).rev() {
            acc = acc.double(f, a, b);
            let on_g = u1.bit(i);
            let on_q = u2.bit(i);
            if on_g && on_q {
                acc = acc.add(&sum, f, a, b);
            } else if on_g {
                acc = acc.add(g, f, a, b);
            } else if on_q {
                acc = acc.add(q, f, a, b);
            }
        }
        acc
    }
}

struct BinaryCurve {
    f: BinaryField,
    a: BigUint,
    b: BigUint,
    gx: BigUint,
    gy: BigUint,
    n: BigUint,
}

impl BinaryCurve {
    fn multiply_g(&self, mut k: BigUint) -> Result<(BigUint, BigUint), JsError> {
        if k.bits() == 0 || k >= self.n {
            return Err(JsError::new("EC scalar is outside 1..n-1."));
        }
        let mut r = LdPoint::infinity();
        let mut base = LdPoint::affine(self.gx.clone(), self.gy.clone());
        while k.bits() > 0 {
            if k.bit(0) {
                r = r.add(&base, &self.f, &self.a, &self.b);
            }
            base = base.double(&self.f, &self.a, &self.b);
            k.shr_assign(1u32);
        }
        r.to_affine(&self.f)
    }
}

/// Multiply the generator by `scalar`.
///
/// Every integer is an unsigned big-endian byte string. `poly` is the reduction
/// polynomial, including the x^m term.
pub fn multiply_g(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    gx: &[u8],
    gy: &[u8],
    order: &[u8],
    scalar: &[u8],
) -> Result<(BigUint, BigUint), JsError> {
    let f = BinaryField::new(BigUint::from_bytes_be(poly))?;
    let curve = BinaryCurve {
        a: f.reduce(BigUint::from_bytes_be(a)),
        b: f.reduce(BigUint::from_bytes_be(b)),
        gx: f.reduce(BigUint::from_bytes_be(gx)),
        gy: f.reduce(BigUint::from_bytes_be(gy)),
        n: BigUint::from_bytes_be(order),
        f,
    };
    curve.multiply_g(BigUint::from_bytes_be(scalar))
}

pub fn on_curve(poly: &[u8], a: &[u8], b: &[u8], x: &[u8], y: &[u8]) -> Result<bool, JsError> {
    let f = BinaryField::new(BigUint::from_bytes_be(poly))?;
    Ok(f.on_curve(
        &f.reduce(BigUint::from_bytes_be(a)),
        &f.reduce(BigUint::from_bytes_be(b)),
        &BigUint::from_bytes_be(x),
        &BigUint::from_bytes_be(y),
    ))
}

/// SEC1 point encoding. Compressed points use the least significant bit of y/x,
/// or of y when x is 0.
pub fn encode(poly: &[u8], x: &[u8], y: &[u8], compressed: bool) -> Result<Vec<u8>, JsError> {
    let f = BinaryField::new(BigUint::from_bytes_be(poly))?;
    let x = f.reduce(BigUint::from_bytes_be(x));
    let y = f.reduce(BigUint::from_bytes_be(y));
    let x_bytes = f.fe_bytes(&x)?;
    if !compressed {
        let mut out = Vec::with_capacity(1 + 2 * x_bytes.len());
        out.push(0x04);
        out.extend_from_slice(&x_bytes);
        out.extend(f.fe_bytes(&y)?);
        return Ok(out);
    }
    let odd = if x.bits() == 0 {
        y.bit(0)
    } else {
        f.mul(&y, &f.inv(&x)?).bit(0)
    };
    let mut out = Vec::with_capacity(1 + x_bytes.len());
    out.push(if odd { 0x03 } else { 0x02 });
    out.extend_from_slice(&x_bytes);
    Ok(out)
}

/// Decode a SEC1 point. Compressed points are recovered with the half-trace.
pub fn decode(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
    point: &[u8],
) -> Result<(BigUint, BigUint), JsError> {
    if point.is_empty() {
        return Err(JsError::new("Empty EC point."));
    }
    let f = BinaryField::new(BigUint::from_bytes_be(poly))?;
    let a = f.reduce(BigUint::from_bytes_be(a));
    let b = f.reduce(BigUint::from_bytes_be(b));
    let width = f.field_bytes();
    let pc = point[0];
    if pc == 0x04 {
        if point.len() != 1 + 2 * width {
            return Err(JsError::new("Uncompressed point has the wrong length."));
        }
        let x = BigUint::from_bytes_be(&point[1..1 + width]);
        let y = BigUint::from_bytes_be(&point[1 + width..]);
        if !f.on_curve(&a, &b, &x, &y) {
            return Err(JsError::new("Point is not on the curve."));
        }
        return Ok((x, y));
    }
    if pc != 0x02 && pc != 0x03 {
        return Err(JsError::new("Point prefix is not 0x02, 0x03, or 0x04."));
    }
    if point.len() != 1 + width {
        return Err(JsError::new("Compressed point has the wrong length."));
    }
    let x = BigUint::from_bytes_be(&point[1..]);
    let y_bit = (pc & 1) == 1;
    let y = if x.bits() == 0 {
        let root = f.sqrt(&b);
        if root.bit(0) == y_bit {
            root
        } else {
            BigUint::from(0u32)
        }
    } else {
        let inv_x = f.inv(&x)?;
        let beta = f.add(&f.add(&x, &a), &f.mul(&b, &f.sqr(&inv_x)));
        let mut yp = f.half_trace(&beta);
        if yp.bit(0) != y_bit {
            yp ^= BigUint::from(1u32);
        }
        f.mul(&yp, &x)
    };
    if !f.on_curve(&a, &b, &x, &y) {
        return Err(JsError::new(
            "Compressed point did not decompress onto the curve.",
        ));
    }
    Ok((x, y))
}

/// SEC1 ECDSA verification over a binary curve. `public_key` is a SEC1 point.
/// Returns false when `(r, s)` is out of range or the equation fails.
pub fn ecdsa_verify(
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
    let Some(challenge) = crate::ecdsa::challenge(order, hash, r, s)? else {
        return Ok(false);
    };
    let f = BinaryField::new(BigUint::from_bytes_be(poly))?;
    let a_fe = f.reduce(BigUint::from_bytes_be(a));
    let b_fe = f.reduce(BigUint::from_bytes_be(b));
    let (qx, qy) = decode(poly, a, b, public_key)?;
    let g = LdPoint::affine(
        f.reduce(BigUint::from_bytes_be(gx)),
        f.reduce(BigUint::from_bytes_be(gy)),
    );
    let q = LdPoint::affine(qx, qy);
    if BigUint::from_bytes_be(cofactor) != BigUint::from(1u32)
        && !q.scale(challenge.n.clone(), &f, &a_fe, &b_fe).is_inf()
    {
        return Err(JsError::new(
            "EC public key is not in the prime-order subgroup.",
        ));
    }
    let point = LdPoint::shamir(&g, &challenge.u1, &q, &challenge.u2, &f, &a_fe, &b_fe);
    if point.is_inf() {
        return Ok(false);
    }
    let (x, _) = point.to_affine(&f)?;
    Ok(x % challenge.n == challenge.r)
}

/// SEC1 ECDSA signing over a binary curve. `hash` is the raw digest.
/// A nonce that yields `r = 0` or `s = 0` returns an error the caller can retry.
pub fn ecdsa_sign(
    poly: &[u8],
    a: &[u8],
    b: &[u8],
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
    let f = BinaryField::new(BigUint::from_bytes_be(poly))?;
    let a_fe = f.reduce(BigUint::from_bytes_be(a));
    let b_fe = f.reduce(BigUint::from_bytes_be(b));
    let g = LdPoint::affine(
        f.reduce(BigUint::from_bytes_be(gx)),
        f.reduce(BigUint::from_bytes_be(gy)),
    );
    let point = g.scale(k.clone(), &f, &a_fe, &b_fe);
    if point.is_inf() {
        return Err(JsError::new("ECDSA nonce must be retried."));
    }
    let (x, _) = point.to_affine(&f)?;
    crate::ecdsa::signature_scalars(&n, &x, &d, &k, hash)
}

/// SEC1 ECDH without the cofactor. Returns the fixed-width big-endian x coordinate of `d * Q`.
pub fn ecdh(
    poly: &[u8],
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
    let f = BinaryField::new(BigUint::from_bytes_be(poly))?;
    let a_fe = f.reduce(BigUint::from_bytes_be(a));
    let b_fe = f.reduce(BigUint::from_bytes_be(b));
    let (qx, qy) = decode(poly, a, b, public_key)?;
    let point = LdPoint::affine(qx, qy).scale(d, &f, &a_fe, &b_fe);
    if point.is_inf() {
        return Err(JsError::new("ECDH produced the point at infinity."));
    }
    let (x, _) = point.to_affine(&f)?;
    f.fe_bytes(&x)
}

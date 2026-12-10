use num_bigint::BigUint;
use std::ops::ShrAssign;
use wasm_bindgen::JsError;

#[derive(Clone)]
pub struct PrimeField {
    pub p: BigUint,
}

impl PrimeField {
    pub fn new(p: BigUint) -> Result<Self, JsError> {
        if p.bits() < 2 || !p.bit(0) {
            return Err(JsError::new("Prime modulus must be an odd prime."));
        }
        Ok(Self { p })
    }

    pub fn red(&self, n: &BigUint) -> BigUint {
        n % &self.p
    }

    pub fn add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + b) % &self.p
    }

    pub fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let a = self.red(a);
        let b = self.red(b);
        if a >= b {
            a - b
        } else {
            &self.p - (b - a)
        }
    }

    pub fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % &self.p
    }

    pub fn sq(&self, a: &BigUint) -> BigUint {
        self.mul(a, a)
    }

    pub fn inv(&self, a: &BigUint) -> Result<BigUint, JsError> {
        let a = self.red(a);
        if a.bits() == 0 {
            return Err(JsError::new("Division by zero in the prime field."));
        }
        Ok(modpow(&a, &(&self.p - 2u32), &self.p))
    }

    pub fn sqrt(&self, n: &BigUint) -> Option<BigUint> {
        let n = self.red(n);
        if n.bits() == 0 {
            return Some(n);
        }
        let exp = (&self.p - 1u32) >> 1u32;
        if modpow(&n, &exp, &self.p) != BigUint::from(1u32) {
            return None;
        }
        if &self.p & BigUint::from(3u32) == BigUint::from(3u32) {
            let e = (&self.p + 1u32) >> 2u32;
            return Some(modpow(&n, &e, &self.p));
        }
        let mut q = &self.p - 1u32;
        let mut s = 0u32;
        while !q.bit(0) {
            q.shr_assign(1u32);
            s += 1;
        }
        let mut z = BigUint::from(2u32);
        while modpow(&z, &((&self.p - 1u32) >> 1u32), &self.p) == BigUint::from(1u32) {
            z += 1u32;
        }
        let mut m = s;
        let mut c = modpow(&z, &q, &self.p);
        let mut r = modpow(&n, &((&q + 1u32) >> 1u32), &self.p);
        let mut t = modpow(&n, &q, &self.p);
        while t != BigUint::from(1u32) {
            let mut i = 1u32;
            let mut t2i = self.sq(&t);
            while t2i != BigUint::from(1u32) {
                t2i = self.sq(&t2i);
                i += 1;
                if i == m {
                    return None;
                }
            }
            let mut b = c.clone();
            for _ in 0..(m - i - 1) {
                b = self.sq(&b);
            }
            r = self.mul(&r, &b);
            let b2 = self.sq(&b);
            t = self.mul(&t, &b2);
            c = b2;
            m = i;
        }
        Some(r)
    }
}

pub fn modpow(base: &BigUint, exp: &BigUint, m: &BigUint) -> BigUint {
    let mut base = base.clone();
    let mut exp = exp.clone();
    let mut result = BigUint::from(1u32);
    base %= m;
    while exp.bits() > 0 {
        if exp.bit(0) {
            result = (result * &base) % m;
        }
        base = (&base * &base) % m;
        exp.shr_assign(1u32);
    }
    result
}

pub fn parse_dec(text: &str) -> BigUint {
    BigUint::parse_bytes(text.as_bytes(), 10).expect("decimal constant")
}

pub fn le_bytes(n: &BigUint, len: usize) -> Vec<u8> {
    let mut out = n.to_bytes_le();
    out.resize(len, 0);
    out
}

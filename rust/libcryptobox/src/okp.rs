use num_bigint::BigUint;
use sha2::{Digest, Sha512};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use std::ops::ShrAssign;
use wasm_bindgen::JsError;

use crate::field::{le_bytes, parse_dec, PrimeField};

struct Ext {
    x: BigUint,
    y: BigUint,
    z: BigUint,
    t: BigUint,
}

fn ed25519_p() -> BigUint {
    (BigUint::from(1u32) << 255u32) - 19u32
}

fn ed448_p() -> BigUint {
    (BigUint::from(1u32) << 448u32) - (BigUint::from(1u32) << 224u32) - 1u32
}

/// Twisted Edwards with a = -1. `kd` is 2d.
fn add_neg_one(p: &Ext, q: &Ext, f: &PrimeField, kd: &BigUint) -> Ext {
    let a = f.mul(&f.sub(&p.y, &p.x), &f.sub(&q.y, &q.x));
    let b = f.mul(&f.add(&p.y, &p.x), &f.add(&q.y, &q.x));
    let c = f.mul(&f.mul(&p.t, kd), &q.t);
    let d = f.mul(&p.z, &f.mul(&q.z, &BigUint::from(2u32)));
    let e = f.sub(&b, &a);
    let ff = f.sub(&d, &c);
    let g = f.add(&d, &c);
    let h = f.add(&b, &a);
    Ext {
        x: f.mul(&e, &ff),
        y: f.mul(&g, &h),
        t: f.mul(&e, &h),
        z: f.mul(&ff, &g),
    }
}

fn mul_ext(base: Ext, mut k: BigUint, f: &PrimeField, kd: &BigUint) -> Ext {
    let mut r = Ext {
        x: BigUint::from(0u32),
        y: BigUint::from(1u32),
        z: BigUint::from(1u32),
        t: BigUint::from(0u32),
    };
    let mut acc = base;
    while k.bits() > 0 {
        if k.bit(0) {
            r = add_neg_one(&r, &acc, f, kd);
        }
        acc = add_neg_one(&acc, &acc, f, kd);
        k.shr_assign(1u32);
    }
    r
}

fn affine_ed(p: &Ext, f: &PrimeField) -> Result<(BigUint, BigUint), JsError> {
    let inv = f.inv(&p.z)?;
    Ok((f.mul(&p.x, &inv), f.mul(&p.y, &inv)))
}

fn encode_ed(x: &BigUint, y: &BigUint, len: usize) -> Vec<u8> {
    let mut out = le_bytes(y, len);
    if x.bit(0) {
        let last = out.len() - 1;
        out[last] |= 0x80;
    }
    out
}

pub fn ed25519_public(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    if seed.len() != 32 {
        return Err(JsError::new("Ed25519 private keys are 32 bytes."));
    }
    let digest = Sha512::digest(seed);
    let mut scalar = digest[..32].to_vec();
    scalar[0] &= 248;
    scalar[31] &= 63;
    scalar[31] |= 64;
    let f = PrimeField { p: ed25519_p() };
    let d =
        parse_dec("37095705934669439343138083508754565189542113879843219016388785533085940283555");
    let kd = f.mul(&d, &BigUint::from(2u32));
    let gx =
        parse_dec("15112221349535400772501151409588531511454012693041857206046113283949847762202");
    let gy =
        parse_dec("46316835694926478169428394003475163141307993866256225615783033603165251855960");
    let base = Ext {
        t: f.mul(&gx, &gy),
        x: gx,
        y: gy,
        z: BigUint::from(1u32),
    };
    let point = mul_ext(base, BigUint::from_bytes_le(&scalar), &f, &kd);
    let (x, y) = affine_ed(&point, &f)?;
    Ok(encode_ed(&x, &y, 32))
}

/// Edwards addition for a = 1, projective X:Y:Z.
fn add_one(
    p: &(BigUint, BigUint, BigUint),
    q: &(BigUint, BigUint, BigUint),
    f: &PrimeField,
    d: &BigUint,
) -> (BigUint, BigUint, BigUint) {
    let (x1, y1, z1) = p;
    let (x2, y2, z2) = q;
    let a = f.mul(z1, z2);
    let b = f.sq(&a);
    let c = f.mul(x1, x2);
    let dd = f.mul(y1, y2);
    let e = f.mul(d, &f.mul(&c, &dd));
    let ff = f.sub(&b, &e);
    let g = f.add(&b, &e);
    let h = f.mul(&f.add(x1, y1), &f.add(x2, y2));
    let x3 = f.mul(&f.mul(&a, &ff), &f.sub(&f.sub(&h, &c), &dd));
    let y3 = f.mul(&f.mul(&a, &g), &f.sub(&dd, &c));
    let z3 = f.mul(&ff, &g);
    (x3, y3, z3)
}

fn mul_one(
    mut base: (BigUint, BigUint, BigUint),
    mut k: BigUint,
    f: &PrimeField,
    d: &BigUint,
) -> (BigUint, BigUint, BigUint) {
    let mut r = (
        BigUint::from(0u32),
        BigUint::from(1u32),
        BigUint::from(1u32),
    );
    while k.bits() > 0 {
        if k.bit(0) {
            r = add_one(&r, &base, f, d);
        }
        base = add_one(&base, &base, f, d);
        k.shr_assign(1u32);
    }
    r
}

pub fn ed448_public(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    if seed.len() != 57 {
        return Err(JsError::new("Ed448 private keys are 57 bytes."));
    }
    let mut hasher = Shake256::default();
    hasher.update(seed);
    let mut wide = [0u8; 114];
    hasher.finalize_xof().read(&mut wide);
    wide[0] &= 0xfc;
    wide[55] |= 0x80;
    wide[56] = 0;
    let f = PrimeField { p: ed448_p() };
    let d = f.sub(&BigUint::from(0u32), &BigUint::from(39081u32));
    let gx = parse_dec("224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710");
    let gy = parse_dec("298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660");
    let point = mul_one(
        (gx, gy, BigUint::from(1u32)),
        BigUint::from_bytes_le(&wide[..57]),
        &f,
        &d,
    );
    let inv = f.inv(&point.2)?;
    let x = f.mul(&point.0, &inv);
    let y = f.mul(&point.1, &inv);
    Ok(encode_ed(&x, &y, 57))
}

fn xmul(u: &BigUint, k: &BigUint, bits: i32, a24: u32, f: &PrimeField) -> Result<BigUint, JsError> {
    let mut x2 = BigUint::from(1u32);
    let mut z2 = BigUint::from(0u32);
    let mut x3 = u.clone();
    let mut z3 = BigUint::from(1u32);
    let mut swap = false;
    for t in (0..bits).rev() {
        let kt = k.bit(t as u64);
        if swap != kt {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = kt;
        let a = f.add(&x2, &z2);
        let aa = f.sq(&a);
        let b = f.sub(&x2, &z2);
        let bb = f.sq(&b);
        let e = f.sub(&aa, &bb);
        let c = f.add(&x3, &z3);
        let d = f.sub(&x3, &z3);
        let da = f.mul(&d, &a);
        let cb = f.mul(&c, &b);
        x3 = f.sq(&f.add(&da, &cb));
        z3 = f.mul(u, &f.sq(&f.sub(&da, &cb)));
        x2 = f.mul(&aa, &bb);
        z2 = f.mul(&e, &f.add(&aa, &f.mul(&e, &BigUint::from(a24))));
    }
    if swap {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }
    Ok(f.mul(&x2, &f.inv(&z2)?))
}

fn clamp_x25519(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    if seed.len() != 32 {
        return Err(JsError::new("X25519 private keys are 32 bytes."));
    }
    let mut scalar = seed.to_vec();
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    Ok(scalar)
}

fn clamp_x448(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    if seed.len() != 56 {
        return Err(JsError::new("X448 private keys are 56 bytes."));
    }
    let mut scalar = seed.to_vec();
    scalar[0] &= 252;
    scalar[55] |= 128;
    Ok(scalar)
}

pub fn x25519_public(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    let scalar = clamp_x25519(seed)?;
    let f = PrimeField { p: ed25519_p() };
    let u = xmul(
        &BigUint::from(9u32),
        &BigUint::from_bytes_le(&scalar),
        255,
        121665,
        &f,
    )?;
    Ok(le_bytes(&u, 32))
}

pub fn x448_public(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    let scalar = clamp_x448(seed)?;
    let f = PrimeField { p: ed448_p() };
    let u = xmul(
        &BigUint::from(5u32),
        &BigUint::from_bytes_le(&scalar),
        448,
        39081,
        &f,
    )?;
    Ok(le_bytes(&u, 56))
}

pub fn x25519(seed: &[u8], peer: &[u8]) -> Result<Vec<u8>, JsError> {
    if peer.len() != 32 {
        return Err(JsError::new("X25519 public keys are 32 bytes."));
    }
    let scalar = clamp_x25519(seed)?;
    let mut u = peer.to_vec();
    u[31] &= 127;
    let f = PrimeField { p: ed25519_p() };
    let out = xmul(
        &BigUint::from_bytes_le(&u),
        &BigUint::from_bytes_le(&scalar),
        255,
        121665,
        &f,
    )?;
    let bytes = le_bytes(&out, 32);
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(JsError::new("X25519 shared secret is all zeros."));
    }
    Ok(bytes)
}

pub fn x448(seed: &[u8], peer: &[u8]) -> Result<Vec<u8>, JsError> {
    if peer.len() != 56 {
        return Err(JsError::new("X448 public keys are 56 bytes."));
    }
    let scalar = clamp_x448(seed)?;
    let f = PrimeField { p: ed448_p() };
    let out = xmul(
        &BigUint::from_bytes_le(peer),
        &BigUint::from_bytes_le(&scalar),
        448,
        39081,
        &f,
    )?;
    let bytes = le_bytes(&out, 56);
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(JsError::new("X448 shared secret is all zeros."));
    }
    Ok(bytes)
}

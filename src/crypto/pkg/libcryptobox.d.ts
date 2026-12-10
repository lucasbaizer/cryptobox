/* tslint:disable */
/* eslint-disable */

/**
 * Affine point coordinates, each a big-endian integer with no fixed width.
 */
export class AffinePoint {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly x: Uint8Array;
    readonly y: Uint8Array;
}

/**
 * ECDSA `(r, s)`, each a big-endian integer with no fixed width.
 */
export class EcdsaSignature {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly r: Uint8Array;
    readonly s: Uint8Array;
}

/**
 * Decode a SEC1 binary-curve point to affine coordinates.
 */
export function binary_decode(poly: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], encoded: Uint8Array | number[]): AffinePoint;

/**
 * ECDH on a binary curve. Returns the fixed-width x coordinate of `scalar * public_key`.
 */
export function binary_ecdh(poly: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], order: Uint8Array | number[], public_key: Uint8Array | number[], scalar: Uint8Array | number[]): Uint8Array;

/**
 * Sign with an explicit nonce on a binary curve. `hash` is the digest, not the message.
 */
export function binary_ecdsa_sign(poly: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], gx: Uint8Array | number[], gy: Uint8Array | number[], order: Uint8Array | number[], private_d: Uint8Array | number[], hash: Uint8Array | number[], nonce_k: Uint8Array | number[]): EcdsaSignature;

/**
 * Verify an ECDSA signature on a binary curve. `hash` is the digest, not the message.
 */
export function binary_ecdsa_verify(poly: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], gx: Uint8Array | number[], gy: Uint8Array | number[], order: Uint8Array | number[], cofactor: Uint8Array | number[], public_key: Uint8Array | number[], hash: Uint8Array | number[], r: Uint8Array | number[], s: Uint8Array | number[]): boolean;

/**
 * SEC1 encoding of a binary-curve point. Integers are unsigned big-endian.
 */
export function binary_encode(poly: Uint8Array | number[], x: Uint8Array | number[], y: Uint8Array | number[], compressed: boolean): Uint8Array;

/**
 * Multiply the generator of a binary curve. Integers are unsigned big-endian.
 * `poly` is the reduction polynomial, including the x^m term.
 */
export function binary_multiply_g(poly: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], gx: Uint8Array | number[], gy: Uint8Array | number[], order: Uint8Array | number[], scalar: Uint8Array | number[]): AffinePoint;

export function binary_on_curve(poly: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], x: Uint8Array | number[], y: Uint8Array | number[]): boolean;

export function ed25519_public_key(seed: Uint8Array | number[]): Uint8Array;

export function ed448_public_key(seed: Uint8Array | number[]): Uint8Array;

/**
 * Decode a SEC1 prime-field point to affine coordinates.
 */
export function prime_decode(modulus: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], encoded: Uint8Array | number[]): AffinePoint;

/**
 * Recover y from x. `y_odd` selects the root whose least significant bit is 1.
 */
export function prime_decompress(modulus: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], x: Uint8Array | number[], y_odd: boolean): AffinePoint;

/**
 * ECDH on a prime-field curve. Returns the fixed-width x coordinate of `scalar * public_key`.
 */
export function prime_ecdh(modulus: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], order: Uint8Array | number[], public_key: Uint8Array | number[], scalar: Uint8Array | number[]): Uint8Array;

/**
 * Sign with an explicit nonce on a prime-field curve. `hash` is the digest, not the message.
 */
export function prime_ecdsa_sign(modulus: Uint8Array | number[], a: Uint8Array | number[], gx: Uint8Array | number[], gy: Uint8Array | number[], order: Uint8Array | number[], private_d: Uint8Array | number[], hash: Uint8Array | number[], nonce_k: Uint8Array | number[]): EcdsaSignature;

/**
 * Verify an ECDSA signature on a prime-field curve. `hash` is the digest, not the message.
 */
export function prime_ecdsa_verify(modulus: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], gx: Uint8Array | number[], gy: Uint8Array | number[], order: Uint8Array | number[], cofactor: Uint8Array | number[], public_key: Uint8Array | number[], hash: Uint8Array | number[], r: Uint8Array | number[], s: Uint8Array | number[]): boolean;

/**
 * SEC1 encoding of a prime-field point. Integers are unsigned big-endian.
 */
export function prime_encode(modulus: Uint8Array | number[], x: Uint8Array | number[], y: Uint8Array | number[], compressed: boolean): Uint8Array;

/**
 * Multiply the generator of a short-Weierstrass prime-field curve.
 * Integers are unsigned big-endian. `modulus` is the field prime.
 */
export function prime_multiply_g(modulus: Uint8Array | number[], a: Uint8Array | number[], gx: Uint8Array | number[], gy: Uint8Array | number[], order: Uint8Array | number[], scalar: Uint8Array | number[]): AffinePoint;

export function prime_on_curve(modulus: Uint8Array | number[], a: Uint8Array | number[], b: Uint8Array | number[], x: Uint8Array | number[], y: Uint8Array | number[]): boolean;

/**
 * X25519 Diffie-Hellman. `scalar` is the 32-byte private key and `peer` is the 32-byte public key.
 */
export function x25519(scalar: Uint8Array | number[], peer: Uint8Array | number[]): Uint8Array;

export function x25519_public_key(seed: Uint8Array | number[]): Uint8Array;

/**
 * X448 Diffie-Hellman. `scalar` is the 56-byte private key and `peer` is the 56-byte public key.
 */
export function x448(scalar: Uint8Array | number[], peer: Uint8Array | number[]): Uint8Array;

export function x448_public_key(seed: Uint8Array | number[]): Uint8Array;

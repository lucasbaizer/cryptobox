import { hmac as nobleHmac } from "@noble/hashes/hmac.js";
import { sha3_224, sha3_256, sha3_384, sha3_512 } from "@noble/hashes/sha3.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { asnInteger, intOf, parseDer, sequence } from "./asn1";
import type { AnalysisField } from "./analyze";
import { b64ToBytes, b64urlToBytes, be, bitLength, bytesToB64, bytesToHex, concat, fromBe, hexToBytes } from "./bytes";
import { curveByName, randomScalar, type CurveInfo } from "./curves";
import { parseKey } from "./keys";
import { binary_ecdsa_sign, binary_ecdsa_verify, prime_ecdsa_sign, prime_ecdsa_verify } from "./pkg/libcryptobox.js";

export const HASHES = [
  "SHA-256",
  "SHA-384",
  "SHA-512",
  "SHA-224",
  "SHA3-224",
  "SHA3-256",
  "SHA3-384",
  "SHA3-512",
] as const;
export type HashAlg = (typeof HASHES)[number];

export type Verification = {
  valid: boolean;
  summary: string;
  fields: AnalysisField[];
};

export type NonceMode = "random" | "rfc6979";

export type SignatureResult = {
  summary: string;
  fields: AnalysisField[];
  signatureHex: string;
};

const NONCE_RETRY = "ECDSA nonce must be retried.";
const MAX_ATTEMPTS = 16;

export async function signEcdsa(
  keyText: string,
  message: Uint8Array,
  hash: HashAlg,
  nonce: NonceMode,
): Promise<SignatureResult> {
  const key = parseKey(keyText);
  if (key.kind !== "ec" || key.publicOnly || key.d === undefined) {
    throw new Error("ECDSA signing needs an elliptic-curve private key.");
  }
  const curve = curveByName(key.curve);
  const digest = await digestMessage(hash, message);
  const deterministic = nonce === "rfc6979" ? await Rfc6979Nonce.create(hash, curve.param.n, key.d, digest) : null;
  let scalars: { r: bigint; s: bigint } | null = null;
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const k = deterministic ? await deterministic.next() : randomScalar(curve);
    try {
      scalars = ecdsaSign(curve, key.d, digest, k);
      break;
    } catch (err) {
      if (err instanceof Error && err.message === NONCE_RETRY) continue;
      throw err;
    }
  }
  if (!scalars) throw new Error("Could not produce an ECDSA signature.");
  const der = sequence([asnInteger(scalars.r), asnInteger(scalars.s)]);
  const raw = concat(be(scalars.r, curve.scalarBytes), be(scalars.s, curve.scalarBytes));
  const signatureHex = bytesToHex(der);
  return {
    summary: `ECDSA ${key.curve} signature`,
    signatureHex,
    fields: [
      { label: "Curve", value: key.curve },
      { label: "Hash", value: hash },
      { label: "Nonce", value: nonce === "rfc6979" ? "RFC 6979" : "random" },
      { label: "DER", value: signatureHex, mono: true },
      { label: "DER Base64", value: bytesToB64(der), mono: true },
      { label: "raw r||s", value: bytesToHex(raw), mono: true },
      { label: "r", value: hexInt(scalars.r), mono: true },
      { label: "s", value: hexInt(scalars.s), mono: true },
    ],
  };
}

function ecdsaSign(curve: CurveInfo, d: bigint, digest: Uint8Array, k: bigint): { r: bigint; s: bigint } {
  const field = unsignedBytes(curve.param.p);
  const a = unsignedBytes(curve.param.a);
  const gx = unsignedBytes(curve.param.gx);
  const gy = unsignedBytes(curve.param.gy);
  const order = unsignedBytes(curve.param.n);
  const priv = unsignedBytes(d);
  const nonce = unsignedBytes(k);
  const signed = curve.param.kind === "prime"
    ? prime_ecdsa_sign(field, a, gx, gy, order, priv, digest, nonce)
    : binary_ecdsa_sign(field, a, unsignedBytes(curve.param.b), gx, gy, order, priv, digest, nonce);
  try {
    return { r: fromBe(signed.r), s: fromBe(signed.s) };
  } finally {
    signed.free();
  }
}

// RFC 6979 section 3.2. The first sample uses the initialized V.
// A later sample, and any candidate outside 1..n-1, applies the 0x00 update first.
class Rfc6979Nonce {
  private needUpdate = false;
  private readonly hash: HashAlg;
  private readonly order: bigint;
  private readonly qlen: number;
  private v: Uint8Array;
  private k: Uint8Array;

  private constructor(hash: HashAlg, order: bigint, qlen: number, v: Uint8Array, k: Uint8Array) {
    this.hash = hash;
    this.order = order;
    this.qlen = qlen;
    this.v = v;
    this.k = k;
  }

  static async create(hash: HashAlg, order: bigint, privateKey: bigint, digest: Uint8Array): Promise<Rfc6979Nonce> {
    const qlen = bitLength(order);
    const rolen = Math.ceil(qlen / 8);
    const xOct = be(privateKey, rolen);
    const hOct = be(bits2int(digest, qlen) % order, rolen);
    let v = new Uint8Array(digest.length).fill(0x01);
    let k = new Uint8Array(digest.length);
    k = await hmac(hash, k, concat(v, Uint8Array.of(0x00), xOct, hOct));
    v = await hmac(hash, k, v);
    k = await hmac(hash, k, concat(v, Uint8Array.of(0x01), xOct, hOct));
    v = await hmac(hash, k, v);
    return new Rfc6979Nonce(hash, order, qlen, v, k);
  }

  async next(): Promise<bigint> {
    for (let i = 0; i < 64; i++) {
      if (this.needUpdate) {
        this.k = await hmac(this.hash, this.k, concat(this.v, Uint8Array.of(0x00)));
        this.v = await hmac(this.hash, this.k, this.v);
      }
      this.needUpdate = true;
      let t = new Uint8Array();
      while (t.length * 8 < this.qlen) {
        this.v = await hmac(this.hash, this.k, this.v);
        t = concat(t, this.v);
      }
      const candidate = bits2int(t, this.qlen);
      if (candidate > 0n && candidate < this.order) return candidate;
    }
    throw new Error("Could not produce an ECDSA signature.");
  }
}

function bits2int(bytes: Uint8Array, qlen: number): bigint {
  const excess = bytes.length * 8 - qlen;
  const value = fromBe(bytes);
  return excess > 0 ? value >> BigInt(excess) : value;
}

// WebCrypto has no SHA3-224, so the four SHA-3 hashes share one implementation.
const SHA3 = {
  "SHA3-224": sha3_224,
  "SHA3-256": sha3_256,
  "SHA3-384": sha3_384,
  "SHA3-512": sha3_512,
} as const;

function sha3(hash: HashAlg) {
  return hash in SHA3 ? SHA3[hash as keyof typeof SHA3] : undefined;
}

async function digestMessage(hash: HashAlg, message: Uint8Array): Promise<Uint8Array> {
  const fn = sha3(hash);
  if (fn) return fn(message);
  return new Uint8Array(await crypto.subtle.digest(hash, message));
}

async function hmac(hash: HashAlg, key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const fn = sha3(hash);
  if (fn) return nobleHmac(fn, key, data);
  const cryptoKey = await crypto.subtle.importKey("raw", key.slice(), { name: "HMAC", hash }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}

export async function verifyEcdsa(
  keyText: string,
  signatureText: string,
  message: Uint8Array,
  hash: HashAlg,
): Promise<Verification> {
  const key = parseKey(keyText);
  if (key.kind !== "ec") throw new Error("ECDSA verification needs an elliptic-curve key.");
  const curve = curveByName(key.curve);
  const signature = parseSignature(signatureText, curve.scalarBytes);
  const digest = await digestMessage(hash, message);
  const params = [
    unsignedBytes(curve.param.p),
    unsignedBytes(curve.param.a),
    unsignedBytes(curve.param.b),
    unsignedBytes(curve.param.gx),
    unsignedBytes(curve.param.gy),
    unsignedBytes(curve.param.n),
    unsignedBytes(curve.param.h),
    key.publicKey,
    digest,
    unsignedBytes(signature.r),
    unsignedBytes(signature.s),
  ] as const;
  const valid = curve.param.kind === "prime"
    ? prime_ecdsa_verify(...params)
    : binary_ecdsa_verify(...params);
  const verdict = valid ? "Valid" : "Invalid";
  return {
    valid,
    summary: `${verdict} ECDSA ${key.curve} signature`,
    fields: [
      { label: "Result", value: verdict },
      { label: "Curve", value: key.curve },
      { label: "Hash", value: hash },
      { label: "Key", value: key.publicOnly ? "public key" : "private key" },
      { label: "Signature", value: signature.format },
      { label: "r", value: hexInt(signature.r), mono: true },
      { label: "s", value: hexInt(signature.s), mono: true },
    ],
  };
}

const ML_DSA = {
  "ML-DSA-44": ml_dsa44,
  "ML-DSA-65": ml_dsa65,
  "ML-DSA-87": ml_dsa87,
} as const;

function mlDsa(param: string) {
  if (param === "ML-DSA-44" || param === "ML-DSA-65" || param === "ML-DSA-87") return ML_DSA[param];
  throw new Error(`Unknown ML-DSA parameter ${param}.`);
}

export function signMlDsa(keyText: string, message: Uint8Array): SignatureResult {
  const key = parseKey(keyText);
  if (key.kind !== "mldsa" || key.publicOnly || !key.expanded) {
    throw new Error("ML-DSA signing needs an ML-DSA private key.");
  }
  const impl = mlDsa(key.param);
  const signature = impl.sign(message, key.expanded);
  const signatureHex = bytesToHex(signature);
  return {
    summary: `${key.param} signature`,
    signatureHex,
    fields: [
      { label: "Parameter", value: key.param },
      { label: "Length", value: `${signature.length} bytes` },
      { label: "Signature", value: signatureHex, mono: true },
      { label: "Signature Base64", value: bytesToB64(signature), mono: true },
    ],
  };
}

export function verifyMlDsa(keyText: string, signatureText: string, message: Uint8Array): Verification {
  const key = parseKey(keyText);
  if (key.kind !== "mldsa") throw new Error("ML-DSA verification needs an ML-DSA key.");
  const impl = mlDsa(key.param);
  const signature = decodeRawSignature(signatureText);
  const expected = impl.lengths.signature ?? 0;
  if (signature.length !== expected) throw new Error(`${key.param} signatures are ${expected} bytes.`);
  const valid = impl.verify(signature, message, key.publicKey);
  const verdict = valid ? "Valid" : "Invalid";
  return {
    valid,
    summary: `${verdict} ${key.param} signature`,
    fields: [
      { label: "Result", value: verdict },
      { label: "Parameter", value: key.param },
      { label: "Key", value: key.publicOnly ? "public key" : "private key" },
      { label: "Length", value: `${signature.length} bytes` },
    ],
  };
}

function decodeRawSignature(text: string): Uint8Array {
  const compact = text.trim().replace(/\s+/g, "");
  if (!compact) throw new Error("Paste a signature first.");
  const bytes = decodeSignature(compact);
  if (bytes.length === 0) throw new Error("Paste a signature first.");
  return bytes;
}

function parseSignature(text: string, scalarBytes: number): { r: bigint; s: bigint; format: "DER" | "raw r||s" } {
  const compact = text.trim().replace(/\s+/g, "");
  if (!compact) throw new Error("Paste a signature first.");
  const bytes = decodeSignature(compact);
  if (bytes.length === 0) throw new Error("Paste a signature first.");
  if (bytes[0] === 0x30) {
    let root;
    try {
      root = parseDer(bytes);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not parse the signature.";
      throw new Error(`ECDSA signature DER is not valid. ${message}`);
    }
    const r = root.children[0];
    const s = root.children[1];
    if (root.cls !== 0 || root.tag !== 16 || root.children.length !== 2 || r?.tag !== 2 || s?.tag !== 2) {
      throw new Error("ECDSA signature DER must be a SEQUENCE of two INTEGERs.");
    }
    return { r: intOf(r), s: intOf(s), format: "DER" };
  }
  if (bytes.length === scalarBytes * 2) {
    return {
      r: fromBe(bytes.subarray(0, scalarBytes)),
      s: fromBe(bytes.subarray(scalarBytes)),
      format: "raw r||s",
    };
  }
  throw new Error("Could not read the signature. Use a DER SEQUENCE of r and s, or raw r||s, as hex or Base64.");
}

function decodeSignature(compact: string): Uint8Array {
  const hexBody = compact.replace(/^0x/i, "");
  if (/^(0x)?[0-9a-fA-F]+$/.test(compact) && hexBody.length % 2 === 0) return hexToBytes(compact);
  if (/^[A-Za-z0-9+/]+=*$/.test(compact)) {
    try {
      return b64ToBytes(compact);
    } catch {
      // Try the URL-safe alphabet below.
    }
  }
  if (/^[A-Za-z0-9_-]+$/.test(compact)) return b64urlToBytes(compact);
  throw new Error("Could not read the signature. Use hex or Base64.");
}

function unsignedBytes(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array();
  return be(n, Math.ceil(bitLength(n) / 8));
}

function hexInt(n: bigint): string {
  if (n === 0n) return "00";
  const hex = n.toString(16);
  return hex.length % 2 ? `0${hex}` : hex;
}

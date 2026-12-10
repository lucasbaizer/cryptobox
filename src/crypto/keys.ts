import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem512, ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  asnInteger,
  asnNull,
  asnOid,
  bitPayload,
  bitString,
  expectTag,
  explicit,
  implicitRaw,
  intOf,
  octetString,
  oidOf,
  parseDer,
  sequence,
  type Asn,
} from "./asn1";
import { b64ToBytes, b64urlToBytes, be, bytesToB64, bytesToB64url, bytesToHex, equalBytes, fromBe, hexToBytes, randomBytes, utf8 } from "./bytes";
import { allCurves, curveByName, curveByOid, randomScalar, type CurveInfo } from "./curves";
import { ed25519_public_key, ed448_public_key, x25519_public_key, x448_public_key } from "./pkg/libcryptobox.js";
import { encodeOpenSshPrivate, encodeOpenSshPublic, isOpenSshPublic, opensshAvailable, opensshPrivateAvailable, parseOpenSshPrivate, parseOpenSshPublic } from "./openssh";
import { decodePem, encodePem } from "./pem";

const RSA_OID = "1.2.840.113549.1.1.1";
const EC_OID = "1.2.840.10045.2.1";

export type OkpAlg = "Ed25519" | "X25519" | "Ed448" | "X448";
export type MlDsaParam = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
export type MlKemParam = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";
export type PqForm = "seed" | "expanded" | "both";

type PqImpl = {
  lengths: { seed?: number; publicKey?: number; secretKey?: number };
  keygen: (seed?: Uint8Array) => { secretKey: Uint8Array; publicKey: Uint8Array };
  getPublicKey: (secret: Uint8Array) => Uint8Array;
};

const OKP: Record<OkpAlg, { oid: string; publicKey: (seed: Uint8Array) => Uint8Array; seed: number; doubled: boolean }> = {
  Ed25519: { oid: "1.3.101.112", publicKey: ed25519_public_key, seed: 32, doubled: true },
  X25519: { oid: "1.3.101.110", publicKey: x25519_public_key, seed: 32, doubled: false },
  Ed448: { oid: "1.3.101.113", publicKey: ed448_public_key, seed: 57, doubled: true },
  X448: { oid: "1.3.101.111", publicKey: x448_public_key, seed: 56, doubled: false },
};

const DSA: Record<MlDsaParam, { oid: string; impl: PqImpl }> = {
  "ML-DSA-44": { oid: "2.16.840.1.101.3.4.3.17", impl: ml_dsa44 },
  "ML-DSA-65": { oid: "2.16.840.1.101.3.4.3.18", impl: ml_dsa65 },
  "ML-DSA-87": { oid: "2.16.840.1.101.3.4.3.19", impl: ml_dsa87 },
};

const KEM: Record<MlKemParam, { oid: string; impl: PqImpl }> = {
  "ML-KEM-512": { oid: "2.16.840.1.101.3.4.4.1", impl: ml_kem512 },
  "ML-KEM-768": { oid: "2.16.840.1.101.3.4.4.2", impl: ml_kem768 },
  "ML-KEM-1024": { oid: "2.16.840.1.101.3.4.4.3", impl: ml_kem1024 },
};

const JOSE_CRV: Record<string, string> = {
  secp192r1: "P-192",
  secp224r1: "P-224",
  secp256r1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521",
  secp256k1: "secp256k1",
};

export type RsaKey = {
  kind: "rsa";
  publicOnly: boolean;
  n: bigint;
  e: bigint;
  d?: bigint;
  p?: bigint;
  q?: bigint;
  dp?: bigint;
  dq?: bigint;
  qi?: bigint;
};

export type EcKey = {
  kind: "ec";
  publicOnly: boolean;
  curve: string;
  d?: bigint;
  publicKey: Uint8Array;
};

export type OkpKey = {
  kind: "okp";
  publicOnly: boolean;
  alg: OkpAlg;
  seed?: Uint8Array;
  publicKey: Uint8Array;
};

export type PqKey = {
  kind: "mldsa" | "mlkem";
  publicOnly: boolean;
  param: MlDsaParam | MlKemParam;
  seed?: Uint8Array;
  expanded?: Uint8Array;
  publicKey: Uint8Array;
};

export type KeyMaterial = RsaKey | EcKey | OkpKey | PqKey;

export type GenRequest =
  | { family: "rsa"; bits: 2048 | 3072 | 4096; exponent: 3 | 65537 }
  | { family: "ec"; curve: string }
  | { family: "okp"; alg: OkpAlg }
  | { family: "mldsa"; param: MlDsaParam }
  | { family: "mlkem"; param: MlKemParam };

export type RawSpec =
  | { family: "ec"; curve: string; role: "private" | "public" }
  | { family: "okp"; alg: OkpAlg; role: "private" | "public" }
  | { family: "mldsa"; param: MlDsaParam; role: "seed" | "expanded" | "public" }
  | { family: "mlkem"; param: MlKemParam; role: "seed" | "expanded" | "public" };

export type FormatInfo = {
  id: string;
  label: string;
  side: "private" | "public";
};

export const FORMATS: FormatInfo[] = [
  { id: "pkcs8-pem", label: "PKCS#8 PEM", side: "private" },
  { id: "pkcs8-der-b64", label: "PKCS#8 DER, Base64", side: "private" },
  { id: "pkcs8-der-hex", label: "PKCS#8 DER, hex", side: "private" },
  { id: "pkcs8-pem-b64", label: "PKCS#8 PEM as Base64", side: "private" },
  { id: "pkcs8-expanded-pem", label: "PKCS#8 PEM, expanded key", side: "private" },
  { id: "pkcs8-expanded-der-b64", label: "PKCS#8 DER, expanded key, Base64", side: "private" },
  { id: "pkcs8-expanded-der-hex", label: "PKCS#8 DER, expanded key, hex", side: "private" },
  { id: "pkcs8-both-pem", label: "PKCS#8 PEM, seed and expanded key", side: "private" },
  { id: "pkcs8-both-der-b64", label: "PKCS#8 DER, seed and expanded key, Base64", side: "private" },
  { id: "pkcs1-pem", label: "PKCS#1 PEM", side: "private" },
  { id: "pkcs1-der-b64", label: "PKCS#1 DER, Base64", side: "private" },
  { id: "pkcs1-der-hex", label: "PKCS#1 DER, hex", side: "private" },
  { id: "sec1-pem", label: "SEC1 PEM", side: "private" },
  { id: "sec1-der-b64", label: "SEC1 DER, Base64", side: "private" },
  { id: "sec1-der-hex", label: "SEC1 DER, hex", side: "private" },
  { id: "raw-priv-hex", label: "Raw private, hex", side: "private" },
  { id: "raw-priv-b64", label: "Raw private, Base64", side: "private" },
  { id: "raw-priv-b64url", label: "Raw private, Base64url", side: "private" },
  { id: "raw-expanded-hex", label: "Raw expanded private, hex", side: "private" },
  { id: "raw-expanded-b64", label: "Raw expanded private, Base64", side: "private" },
  { id: "jwk", label: "JWK / JSON", side: "private" },
  { id: "openssh-priv", label: "OpenSSH private key", side: "private" },
  { id: "spki-pem", label: "SPKI PEM", side: "public" },
  { id: "spki-der-b64", label: "SPKI DER, Base64", side: "public" },
  { id: "spki-der-hex", label: "SPKI DER, hex", side: "public" },
  { id: "spki-pem-b64", label: "SPKI PEM as Base64", side: "public" },
  { id: "spki-compressed-pem", label: "SPKI PEM, compressed point", side: "public" },
  { id: "pkcs1-pub-pem", label: "PKCS#1 public PEM", side: "public" },
  { id: "pkcs1-pub-der-b64", label: "PKCS#1 public DER, Base64", side: "public" },
  { id: "pkcs1-pub-der-hex", label: "PKCS#1 public DER, hex", side: "public" },
  { id: "raw-pub-hex", label: "Raw public, hex", side: "public" },
  { id: "raw-pub-b64", label: "Raw public, Base64", side: "public" },
  { id: "raw-pub-b64url", label: "Raw public, Base64url", side: "public" },
  { id: "jwk-pub", label: "JWK / JSON, public", side: "public" },
  { id: "openssh-pub", label: "OpenSSH public key", side: "public" },
];

export function formatsFor(key: KeyMaterial, side: "private" | "public"): FormatInfo[] {
  return FORMATS.filter((f) => f.side === side && formatApplies(key, f.id));
}

export function algorithmOid(key: KeyMaterial): string {
  if (key.kind === "rsa") return RSA_OID;
  if (key.kind === "ec") return curveByName(key.curve).param.oid;
  if (key.kind === "okp") return OKP[key.alg].oid;
  if (key.kind === "mldsa") return DSA[key.param as MlDsaParam].oid;
  return KEM[key.param as MlKemParam].oid;
}

export function describeKey(key: KeyMaterial): string {
  const side = key.publicOnly ? "public key" : "private key";
  if (key.kind === "rsa") {
    const bits = key.n.toString(16).length * 4;
    return `RSA ${bits}-bit ${side}`;
  }
  if (key.kind === "ec") return `EC ${key.curve} ${side}`;
  if (key.kind === "okp") return `${key.alg} ${side}`;
  if (!key.publicOnly) {
    const parts = [key.seed ? "seed" : "", key.expanded ? "expanded key" : ""].filter(Boolean);
    if (parts.length) return `${key.param} ${side} · ${parts.join(", ")}`;
  }
  return `${key.param} ${side}`;
}

export async function generateKey(req: GenRequest): Promise<KeyMaterial> {
  if (req.family === "rsa") return generateRsa(req.bits, req.exponent);
  if (req.family === "ec") {
    const curve = curveByName(req.curve);
    const d = randomScalar(curve);
    return { kind: "ec", publicOnly: false, curve: curve.param.name, d, publicKey: curve.publicKey(d) };
  }
  if (req.family === "okp") return okpFromSeed(req.alg, randomBytes(OKP[req.alg].seed));
  if (req.family === "mldsa") return pqFromSeed("mldsa", req.param, randomBytes(DSA[req.param].impl.lengths.seed ?? 32));
  return pqFromSeed("mlkem", req.param, randomBytes(KEM[req.param].impl.lengths.seed ?? 64));
}

export function encodeKey(key: KeyMaterial, format: string): string {
  if (!formatApplies(key, format)) {
    throw new Error(`${formatLabel(format)} does not apply to this ${describeKey(key)}.`);
  }
  return encodeUnchecked(key, format);
}

export function parseKey(text: string): KeyMaterial {
  const trimmed = text.trim();
  if (!trimmed) throw new Error("Paste a key first.");
  if (trimmed.startsWith("{")) return parseJwk(trimmed);
  if (trimmed.includes("-----BEGIN OPENSSH PRIVATE KEY-----")) return parseOpenSshPrivate(trimmed);
  if (isOpenSshPublic(trimmed)) return parseOpenSshPublic(trimmed);
  if (trimmed.includes("-----BEGIN ")) return parsePem(trimmed);
  const compact = trimmed.replace(/\s+/g, "");
  if (/^(0x)?[0-9a-fA-F]+$/.test(compact) && compact.replace(/^0x/i, "").length % 2 === 0) {
    try {
      return parseDerKey(hexToBytes(compact));
    } catch {
      // Fall through to Base64. Hex is a subset of the Base64 alphabet.
    }
  }
  try {
    return parseDerKey(b64ToBytes(compact));
  } catch (err) {
    const message = err instanceof Error ? err.message : "Could not parse that key.";
    throw new Error(
      `${message} PEM, DER (hex or Base64), JWK, and OpenSSH are detected automatically. For a raw seed or point, choose Raw input and the algorithm.`,
    );
  }
}

export function parseRawKey(text: string, spec: RawSpec): KeyMaterial {
  const compact = text.trim().replace(/\s+/g, "");
  if (!compact) throw new Error("Paste a key first.");
  const bytes = decodeLoose(compact);
  if (spec.family === "ec") {
    const curve = curveByName(spec.curve);
    if (spec.role === "private") {
      const d = fromBe(bytes);
      if (d <= 0n || d >= curve.param.n) throw new Error("Scalar is outside 1..n-1.");
      return { kind: "ec", publicOnly: false, curve: curve.param.name, d, publicKey: curve.publicKey(d) };
    }
    return { kind: "ec", publicOnly: true, curve: curve.param.name, publicKey: normalizePoint(curve, bytes) };
  }
  if (spec.family === "okp") {
    if (spec.role === "private") return okpFromSeed(spec.alg, normalizeOkpSeed(spec.alg, bytes));
    if (bytes.length !== OKP[spec.alg].seed) throw new Error(`${spec.alg} public keys are ${OKP[spec.alg].seed} bytes.`);
    return { kind: "okp", publicOnly: true, alg: spec.alg, publicKey: bytes };
  }
  const table = spec.family === "mldsa" ? DSA[spec.param] : KEM[spec.param];
  if (spec.role === "public") {
    if (bytes.length !== table.impl.lengths.publicKey) {
      throw new Error(`${spec.param} public keys are ${table.impl.lengths.publicKey} bytes.`);
    }
    return { kind: spec.family, publicOnly: true, param: spec.param, publicKey: bytes };
  }
  if (spec.role === "seed") return pqFromSeed(spec.family, spec.param, bytes);
  if (bytes.length !== table.impl.lengths.secretKey) {
    throw new Error(`${spec.param} expanded private keys are ${table.impl.lengths.secretKey} bytes.`);
  }
  return {
    kind: spec.family,
    publicOnly: false,
    param: spec.param,
    expanded: bytes,
    publicKey: table.impl.getPublicKey(bytes),
  };
}

export function curveNames(): { name: string; kind: "prime" | "binary"; degree: number }[] {
  return allCurves().map((c) => ({ name: c.param.name, kind: c.param.kind, degree: c.degree }));
}

function formatLabel(id: string): string {
  return FORMATS.find((f) => f.id === id)?.label ?? id;
}

function formatApplies(key: KeyMaterial, format: string): boolean {
  const info = FORMATS.find((f) => f.id === format);
  if (!info) return false;
  if (info.side === "private" && key.publicOnly) return false;
  if (format.startsWith("pkcs1") && key.kind !== "rsa") return false;
  if (format.startsWith("sec1") && key.kind !== "ec") return false;
  if (format === "spki-compressed-pem" && key.kind !== "ec") return false;
  if (format.includes("expanded") && key.kind !== "mldsa" && key.kind !== "mlkem") return false;
  if (format.includes("-both") && key.kind !== "mldsa" && key.kind !== "mlkem") return false;
  if (format.startsWith("raw-priv")) {
    if (key.kind === "rsa") return false;
    if ((key.kind === "mldsa" || key.kind === "mlkem") && !key.seed) return false;
    if (key.kind === "ec" && key.d === undefined) return false;
    if (key.kind === "okp" && !key.seed) return false;
  }
  const pq = key.kind === "mldsa" || key.kind === "mlkem";
  if (pq && format.includes("expanded") && !key.expanded) return false;
  if (pq && format.includes("-both") && (!key.seed || !key.expanded)) return false;
  if (format.startsWith("raw-pub") && key.kind === "rsa") return false;
  if (pq && format.startsWith("pkcs8") && !format.includes("expanded") && !format.includes("-both") && !key.seed) {
    return false;
  }
  if (format === "openssh-priv" && !opensshPrivateAvailable(key)) return false;
  if (format === "openssh-pub" && !opensshAvailable(key)) return false;
  return true;
}

function encodeUnchecked(key: KeyMaterial, format: string): string {
  if (format === "openssh-priv") return encodeOpenSshPrivate(key);
  if (format === "openssh-pub") return encodeOpenSshPublic(key);
  if (format === "jwk" || format === "jwk-pub") return `${JSON.stringify(toJwk(key, format === "jwk-pub"), null, 2)}\n`;
  if (format.startsWith("raw-priv")) return wrapRaw(rawPrivate(key), format.replace("raw-priv-", ""));
  if (format.startsWith("raw-expanded")) return wrapRaw(rawExpanded(key), format.replace("raw-expanded-", ""));
  if (format.startsWith("raw-pub")) return wrapRaw(rawPublic(key), format.replace("raw-pub-", ""));
  const der = derFor(key, format);
  if (format.endsWith("-pem")) return encodePem(pemLabel(key, format), der);
  if (format.endsWith("-pem-b64")) return bytesToB64(utf8(encodePem(pemLabel(key, format), der)));
  if (format.endsWith("-der-b64")) return bytesToB64(der);
  if (format.endsWith("-der-hex")) return bytesToHex(der);
  throw new Error(`Unknown format ${format}.`);
}

function wrapRaw(bytes: Uint8Array, how: string): string {
  if (how === "hex") return bytesToHex(bytes);
  if (how === "b64") return bytesToB64(bytes);
  if (how === "b64url") return bytesToB64url(bytes);
  throw new Error(`Unknown raw encoding ${how}.`);
}

function pemLabel(key: KeyMaterial, format: string): string {
  if (format.startsWith("pkcs1-pub")) return "RSA PUBLIC KEY";
  if (format.startsWith("pkcs1")) return "RSA PRIVATE KEY";
  if (format.startsWith("sec1")) return "EC PRIVATE KEY";
  if (format.startsWith("spki") || format.includes("pub")) return "PUBLIC KEY";
  if (key.kind === "rsa" && format.startsWith("pkcs1")) return "RSA PRIVATE KEY";
  return "PRIVATE KEY";
}

function derFor(key: KeyMaterial, format: string): Uint8Array {
  if (format.startsWith("pkcs8-expanded")) return pkcs8(key, "expanded");
  if (format.startsWith("pkcs8-both")) return pkcs8(key, "both");
  if (format.startsWith("pkcs8")) return pkcs8(key, "seed");
  if (format.startsWith("pkcs1-pub")) return rsaPublicDer(asRsa(key));
  if (format.startsWith("pkcs1")) return rsaPrivateDer(asRsa(key));
  if (format.startsWith("sec1")) return sec1Der(asEc(key));
  if (format.startsWith("spki-compressed")) return spki(key, true);
  if (format.startsWith("spki")) return spki(key, false);
  throw new Error(`Format ${format} is not a DER encoding.`);
}

function asRsa(key: KeyMaterial): RsaKey {
  if (key.kind !== "rsa") throw new Error("PKCS#1 is an RSA encoding.");
  return key;
}

function asEc(key: KeyMaterial): EcKey {
  if (key.kind !== "ec") throw new Error("SEC1 is an elliptic-curve encoding.");
  return key;
}

function rsaPrivateDer(key: RsaKey): Uint8Array {
  if (key.d === undefined || key.p === undefined || key.q === undefined || key.dp === undefined || key.dq === undefined || key.qi === undefined) {
    throw new Error("This RSA private key is missing prime factors, so it cannot be written as PKCS#1 or PKCS#8.");
  }
  return sequence([
    asnInteger(0n),
    asnInteger(key.n),
    asnInteger(key.e),
    asnInteger(key.d),
    asnInteger(key.p),
    asnInteger(key.q),
    asnInteger(key.dp),
    asnInteger(key.dq),
    asnInteger(key.qi),
  ]);
}

function rsaPublicDer(key: RsaKey): Uint8Array {
  return sequence([asnInteger(key.n), asnInteger(key.e)]);
}

function sec1Der(key: EcKey): Uint8Array {
  if (key.d === undefined) throw new Error("SEC1 private keys need a scalar.");
  const curve = curveByName(key.curve);
  return sequence([
    asnInteger(1n),
    octetString(be(key.d, curve.scalarBytes)),
    explicit(0, asnOid(curve.param.oid)),
    explicit(1, bitString(key.publicKey)),
  ]);
}

function algorithmId(key: KeyMaterial): Uint8Array {
  if (key.kind === "rsa") return sequence([asnOid(RSA_OID), asnNull()]);
  if (key.kind === "ec") return sequence([asnOid(EC_OID), asnOid(curveByName(key.curve).param.oid)]);
  if (key.kind === "okp") return sequence([asnOid(OKP[key.alg].oid)]);
  const table = key.kind === "mldsa" ? DSA[key.param as MlDsaParam] : KEM[key.param as MlKemParam];
  return sequence([asnOid(table.oid)]);
}

function pkcs8(key: KeyMaterial, form: PqForm): Uint8Array {
  let inner: Uint8Array;
  if (key.kind === "rsa") inner = rsaPrivateDer(key);
  else if (key.kind === "ec") inner = sec1Der(key);
  else if (key.kind === "okp") {
    if (!key.seed) throw new Error("This key has no seed.");
    // RFC 8410 stores the seed as an OCTET STRING inside the PKCS#8 privateKey.
    inner = octetString(key.seed);
  } else inner = pqPrivateChoice(key, form);
  return sequence([asnInteger(0n), algorithmId(key), octetString(inner)]);
}

function pqPrivateChoice(key: PqKey, form: PqForm): Uint8Array {
  if (form === "seed") {
    if (!key.seed) throw new Error("This key has no seed. Use the expanded PKCS#8 form.");
    return implicitRaw(0, key.seed);
  }
  if (form === "expanded") {
    if (!key.expanded) throw new Error("This key has no expanded private key.");
    return octetString(key.expanded);
  }
  if (!key.seed || !key.expanded) throw new Error("Both the seed and the expanded key are required for this form.");
  return sequence([octetString(key.seed), octetString(key.expanded)]);
}

function spki(key: KeyMaterial, compressed: boolean): Uint8Array {
  let bits: Uint8Array;
  if (key.kind === "rsa") bits = rsaPublicDer(key);
  else if (key.kind === "ec") bits = compressed ? curveByName(key.curve).compress(key.publicKey) : key.publicKey;
  else bits = key.publicKey;
  return sequence([algorithmId(key), bitString(bits)]);
}

function rawPrivate(key: KeyMaterial): Uint8Array {
  if (key.kind === "ec") {
    if (key.d === undefined) throw new Error("No scalar.");
    return be(key.d, curveByName(key.curve).scalarBytes);
  }
  if (key.kind === "okp") {
    if (!key.seed) throw new Error("No seed.");
    return key.seed;
  }
  if (key.kind === "mldsa" || key.kind === "mlkem") {
    if (!key.seed) throw new Error("No seed. The expanded key is a separate format.");
    return key.seed;
  }
  throw new Error("RSA private keys do not have a raw form. Use PKCS#1 or PKCS#8.");
}

function rawExpanded(key: KeyMaterial): Uint8Array {
  if ((key.kind !== "mldsa" && key.kind !== "mlkem") || !key.expanded) throw new Error("No expanded private key.");
  return key.expanded;
}

function rawPublic(key: KeyMaterial): Uint8Array {
  if (key.kind === "rsa") throw new Error("RSA public keys do not have a raw form. Use SPKI or PKCS#1.");
  return key.publicKey;
}

function unsigned(n: bigint): Uint8Array {
  const len = Math.max(1, Math.ceil(n.toString(16).length / 2));
  return be(n, len);
}

function toJwk(key: KeyMaterial, publicOnly: boolean): Record<string, string> {
  if (key.kind === "rsa") {
    const jwk: Record<string, string> = { kty: "RSA", n: bytesToB64url(unsigned(key.n)), e: bytesToB64url(unsigned(key.e)) };
    if (!publicOnly && key.d !== undefined && key.p && key.q && key.dp && key.dq && key.qi) {
      jwk.d = bytesToB64url(unsigned(key.d));
      jwk.p = bytesToB64url(unsigned(key.p));
      jwk.q = bytesToB64url(unsigned(key.q));
      jwk.dp = bytesToB64url(unsigned(key.dp));
      jwk.dq = bytesToB64url(unsigned(key.dq));
      jwk.qi = bytesToB64url(unsigned(key.qi));
    }
    return jwk;
  }
  if (key.kind === "ec") {
    const curve = curveByName(key.curve);
    const x = key.publicKey.slice(1, 1 + curve.fieldBytes);
    const y = key.publicKey.slice(1 + curve.fieldBytes);
    const jwk: Record<string, string> = { kty: "EC", crv: JOSE_CRV[curve.param.name] ?? curve.param.name, x: bytesToB64url(x), y: bytesToB64url(y) };
    if (!publicOnly && key.d !== undefined) jwk.d = bytesToB64url(be(key.d, curve.scalarBytes));
    return jwk;
  }
  if (key.kind === "okp") {
    const jwk: Record<string, string> = { kty: "OKP", crv: key.alg, x: bytesToB64url(key.publicKey) };
    if (!publicOnly && key.seed) jwk.d = bytesToB64url(key.seed);
    return jwk;
  }
  const jwk: Record<string, string> = { kty: key.kind === "mldsa" ? "ML-DSA" : "ML-KEM", alg: key.param, pub: bytesToB64url(key.publicKey) };
  if (!publicOnly && key.seed) jwk.seed = bytesToB64url(key.seed);
  if (!publicOnly && key.expanded) jwk.priv = bytesToB64url(key.expanded);
  return jwk;
}

async function generateRsa(bits: 2048 | 3072 | 4096, exponent: 3 | 65537): Promise<RsaKey> {
  const publicExponent = exponent === 3 ? new Uint8Array([3]) : new Uint8Array([0x01, 0x00, 0x01]);
  const pair = await crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: bits, publicExponent, hash: "SHA-256" },
    true,
    ["encrypt", "decrypt"],
  );
  const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const key = parseDerKey(der);
  if (key.kind !== "rsa" || key.publicOnly) throw new Error("WebCrypto did not return an RSA private key.");
  return key;
}

function okpFromSeed(alg: OkpAlg, seed: Uint8Array): OkpKey {
  const spec = OKP[alg];
  const secret = normalizeOkpSeed(alg, seed);
  const pub = spec.publicKey(secret);
  return { kind: "okp", publicOnly: false, alg, seed: secret, publicKey: pub };
}

function unwrapSeed(bytes: Uint8Array, seedLen: number): Uint8Array {
  if (bytes.length === seedLen) return bytes;
  try {
    const node = parseDer(bytes);
    if (node.cls === 0 && node.tag === 4 && !node.constructed && node.value.length === seedLen) return node.value;
  } catch {
    // Not a wrapped OCTET STRING.
  }
  return bytes;
}

function normalizeOkpSeed(alg: OkpAlg, bytes: Uint8Array): Uint8Array {
  const spec = OKP[alg];
  if (bytes.length === spec.seed) return bytes;
  if (spec.doubled && bytes.length === spec.seed * 2) {
    const seed = bytes.slice(0, spec.seed);
    const pub = bytes.slice(spec.seed);
    const derived = spec.publicKey(seed);
    if (!equalBytes(pub, derived)) throw new Error(`${alg} seed and trailing public key do not match.`);
    return seed;
  }
  throw new Error(`${alg} private keys are ${spec.seed} bytes.`);
}

function pqFromSeed(kind: "mldsa" | "mlkem", param: MlDsaParam | MlKemParam, seed: Uint8Array): PqKey {
  const table = kind === "mldsa" ? DSA[param as MlDsaParam] : KEM[param as MlKemParam];
  if (seed.length !== table.impl.lengths.seed) {
    throw new Error(`${param} seeds are ${table.impl.lengths.seed} bytes.`);
  }
  const keys = table.impl.keygen(seed);
  return { kind, publicOnly: false, param, seed, expanded: keys.secretKey, publicKey: keys.publicKey };
}

function parsePem(text: string): KeyMaterial {
  const { label, der } = decodePem(text);
  if (label === "RSA PRIVATE KEY") return finishRsaPrivate(parseRsaPrivate(parseDer(der)));
  if (label === "RSA PUBLIC KEY") return parseRsaPublic(parseDer(der));
  if (label === "EC PRIVATE KEY") return parseSec1(der);
  if (label === "PRIVATE KEY") return parsePkcs8(parseDer(der));
  if (label === "PUBLIC KEY") return parseSpki(parseDer(der));
  throw new Error(`Unsupported PEM label ${label}.`);
}

function parseDerKey(der: Uint8Array): KeyMaterial {
  let root: Asn;
  try {
    root = parseDer(der);
  } catch {
    throw new Error("Not a DER key.");
  }
  if (root.cls !== 0 || root.tag !== 16) throw new Error("Not a DER key.");
  const first = root.children[0];
  if (!first) throw new Error("Empty SEQUENCE.");
  if (first.cls === 0 && first.tag === 16 && root.children[1]?.tag === 3) return parseSpki(root);
  if (first.cls !== 0 || first.tag !== 2) throw new Error("Unrecognized key structure.");
  const version = intOf(first);
  const second = root.children[1];
  if (version === 0n && second?.tag === 16) return parsePkcs8(root);
  if (version === 1n && second?.tag === 16 && root.children[2]?.tag === 4) return parsePkcs8(root);
  if (version === 1n && second?.tag === 4) return parseSec1(der);
  if (version === 0n && second?.tag === 2) return finishRsaPrivate(parseRsaPrivate(root));
  if (root.children.length === 2 && second?.tag === 2) return parseRsaPublic(root);
  throw new Error("Unrecognized key structure.");
}

function parsePkcs8(root: Asn): KeyMaterial {
  const version = intOf(root.children[0]);
  if (version !== 0n && version !== 1n) throw new Error(`Unsupported PKCS#8 version ${version}.`);
  const { oid, param } = parseAlg(root.children[1]);
  const inner = expectTag(root.children[2], 0, 4).value;
  if (oid === RSA_OID) return finishRsaPrivate(parseRsaPrivate(parseDer(inner)));
  if (oid === EC_OID) {
    const hinted = param && param.cls === 0 && param.tag === 6 ? curveByOid(oidOf(param)) : undefined;
    if (param && param.tag === 16) throw new Error("Explicit elliptic-curve parameters are not supported. Use a named curve.");
    return parseSec1(inner, hinted);
  }
  const okp = (Object.keys(OKP) as OkpAlg[]).find((name) => OKP[name].oid === oid);
  if (okp) return okpFromSeed(okp, unwrapSeed(inner, OKP[okp].seed));
  const dsa = (Object.keys(DSA) as MlDsaParam[]).find((name) => DSA[name].oid === oid);
  if (dsa) return parsePq("mldsa", dsa, inner);
  const kem = (Object.keys(KEM) as MlKemParam[]).find((name) => KEM[name].oid === oid);
  if (kem) return parsePq("mlkem", kem, inner);
  throw new Error(`Unsupported algorithm OID ${oid}.`);
}

function parseSpki(root: Asn): KeyMaterial {
  const { oid, param } = parseAlg(root.children[0]);
  const bits = bitPayload(expectTag(root.children[1], 0, 3));
  if (oid === RSA_OID) return parseRsaPublic(parseDer(bits));
  if (oid === EC_OID) {
    if (!param || param.tag !== 6) throw new Error("EC public keys need a named curve.");
    const curve = curveByOid(oidOf(param));
    return { kind: "ec", publicOnly: true, curve: curve.param.name, publicKey: normalizePoint(curve, bits) };
  }
  const okp = (Object.keys(OKP) as OkpAlg[]).find((name) => OKP[name].oid === oid);
  if (okp) {
    if (bits.length !== OKP[okp].seed) throw new Error(`${okp} public keys are ${OKP[okp].seed} bytes.`);
    return { kind: "okp", publicOnly: true, alg: okp, publicKey: bits };
  }
  const dsa = (Object.keys(DSA) as MlDsaParam[]).find((name) => DSA[name].oid === oid);
  if (dsa) return pqPublic("mldsa", dsa, bits);
  const kem = (Object.keys(KEM) as MlKemParam[]).find((name) => KEM[name].oid === oid);
  if (kem) return pqPublic("mlkem", kem, bits);
  throw new Error(`Unsupported algorithm OID ${oid}.`);
}

function parseAlg(node: Asn): { oid: string; param?: Asn } {
  expectTag(node, 0, 16);
  return { oid: oidOf(node.children[0]), param: node.children[1] };
}

function parseRsaPrivate(root: Asn): RsaKey {
  expectTag(root, 0, 16);
  const nums = root.children.filter((c) => c.tag === 2).map(intOf);
  if (nums.length < 9 || nums[0] !== 0n) throw new Error("Expected a two-prime PKCS#1 RSA private key.");
  return {
    kind: "rsa",
    publicOnly: false,
    n: nums[1],
    e: nums[2],
    d: nums[3],
    p: nums[4],
    q: nums[5],
    dp: nums[6],
    dq: nums[7],
    qi: nums[8],
  };
}

function finishRsaPrivate(key: RsaKey): RsaKey {
  if (key.p === undefined || key.q === undefined || key.e === undefined) return key;
  if (key.p * key.q !== key.n) throw new Error("RSA modulus does not equal p × q.");
  return key;
}

function parseRsaPublic(root: Asn): RsaKey {
  expectTag(root, 0, 16);
  if (root.children.length < 2) throw new Error("Expected an RSA public key.");
  return { kind: "rsa", publicOnly: true, n: intOf(root.children[0]), e: intOf(root.children[1]) };
}

function parseSec1(der: Uint8Array, hinted?: CurveInfo): EcKey {
  const root = parseDer(der);
  expectTag(root, 0, 16);
  if (intOf(root.children[0]) !== 1n) throw new Error("Unsupported SEC1 version.");
  const scalar = fromBe(expectTag(root.children[1], 0, 4).value);
  let curve = hinted;
  let embedded: Uint8Array | undefined;
  for (const child of root.children.slice(2)) {
    if (child.cls !== 2) continue;
    if (child.tag === 0) {
      const inner = child.children[0];
      if (!inner || inner.tag !== 6) throw new Error("Explicit elliptic-curve parameters are not supported. Use a named curve.");
      const named = curveByOid(oidOf(inner));
      if (curve && curve.param.oid !== named.param.oid) throw new Error("Curve in the algorithm identifier does not match the SEC1 parameters.");
      curve = named;
    } else if (child.tag === 1) {
      const bits = child.children[0];
      if (bits) embedded = bitPayload(bits);
    }
  }
  if (!curve) throw new Error("Named curve is missing from this EC private key.");
  if (scalar <= 0n || scalar >= curve.param.n) throw new Error("EC scalar is outside 1..n-1.");
  const derived = curve.publicKey(scalar);
  if (embedded && !equalBytes(normalizePoint(curve, embedded), derived)) {
    throw new Error("Embedded public key does not match the private scalar.");
  }
  return { kind: "ec", publicOnly: false, curve: curve.param.name, d: scalar, publicKey: derived };
}

function normalizePoint(curve: CurveInfo, bytes: Uint8Array): Uint8Array {
  if (bytes.length === curve.fieldBytes * 2) {
    return curve.uncompress(new Uint8Array([0x04, ...bytes]));
  }
  return curve.uncompress(bytes);
}

function parsePq(kind: "mldsa" | "mlkem", param: MlDsaParam | MlKemParam, inner: Uint8Array): PqKey {
  const table = kind === "mldsa" ? DSA[param as MlDsaParam] : KEM[param as MlKemParam];
  const seedLen = table.impl.lengths.seed ?? 0;
  const expLen = table.impl.lengths.secretKey ?? 0;
  let seed: Uint8Array | undefined;
  let expanded: Uint8Array | undefined;
  if (inner.length === seedLen) seed = inner;
  else if (inner.length === expLen) expanded = inner;
  else {
    const node = parseDer(inner);
    if (node.cls === 2 && node.tag === 0 && !node.constructed) seed = node.value;
    else if (node.cls === 0 && node.tag === 4 && !node.constructed) expanded = node.value;
    else if (node.cls === 0 && node.tag === 16 && node.children.length >= 2) {
      seed = expectTag(node.children[0], 0, 4).value;
      expanded = expectTag(node.children[1], 0, 4).value;
    } else throw new Error(`Unrecognized ${param} private key.`);
  }
  if (seed && seed.length !== seedLen) throw new Error(`${param} seeds are ${seedLen} bytes.`);
  if (expanded && expanded.length !== expLen) throw new Error(`${param} expanded private keys are ${expLen} bytes.`);
  if (seed) {
    const generated = table.impl.keygen(seed);
    if (expanded && !equalBytes(expanded, generated.secretKey)) {
      throw new Error("Seed and expanded key do not match.");
    }
    return { kind, publicOnly: false, param, seed, expanded: generated.secretKey, publicKey: generated.publicKey };
  }
  if (!expanded) throw new Error(`Empty ${param} private key.`);
  return { kind, publicOnly: false, param, expanded, publicKey: table.impl.getPublicKey(expanded) };
}

function pqPublic(kind: "mldsa" | "mlkem", param: MlDsaParam | MlKemParam, bits: Uint8Array): PqKey {
  const table = kind === "mldsa" ? DSA[param as MlDsaParam] : KEM[param as MlKemParam];
  if (bits.length !== table.impl.lengths.publicKey) {
    throw new Error(`${param} public keys are ${table.impl.lengths.publicKey} bytes.`);
  }
  return { kind, publicOnly: true, param, publicKey: bits };
}

function parseJwk(text: string): KeyMaterial {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error("Invalid JSON.");
  }
  const str = (name: string) => (typeof json[name] === "string" ? (json[name] as string) : undefined);
  const kty = str("kty");
  if (kty === "RSA") {
    const n = str("n");
    const e = str("e");
    if (!n || !e) throw new Error("RSA JWK needs n and e.");
    const key: RsaKey = { kind: "rsa", publicOnly: !str("d"), n: fromBe(b64urlToBytes(n)), e: fromBe(b64urlToBytes(e)) };
    const d = str("d");
    const p = str("p");
    const q = str("q");
    const dp = str("dp");
    const dq = str("dq");
    const qi = str("qi");
    if (d && p && q && dp && dq && qi) {
      key.d = fromBe(b64urlToBytes(d));
      key.p = fromBe(b64urlToBytes(p));
      key.q = fromBe(b64urlToBytes(q));
      key.dp = fromBe(b64urlToBytes(dp));
      key.dq = fromBe(b64urlToBytes(dq));
      key.qi = fromBe(b64urlToBytes(qi));
      key.publicOnly = false;
      return finishRsaPrivate(key);
    }
    if (d) throw new Error("RSA private JWKs need p, q, dp, dq, and qi as well as d.");
    return key;
  }
  if (kty === "EC") {
    const crv = str("crv");
    const x = str("x");
    const y = str("y");
    if (!crv || !x || !y) throw new Error("EC JWK needs crv, x, and y.");
    const curve = curveByName(crv);
    const xb = padLeft(b64urlToBytes(x), curve.fieldBytes);
    const yb = padLeft(b64urlToBytes(y), curve.fieldBytes);
    const point = normalizePoint(curve, concatParts(xb, yb));
    const dText = str("d");
    if (!dText) return { kind: "ec", publicOnly: true, curve: curve.param.name, publicKey: point };
    const d = fromBe(b64urlToBytes(dText));
    const derived = curve.publicKey(d);
    if (!equalBytes(derived, point)) throw new Error("JWK public key does not match d.");
    return { kind: "ec", publicOnly: false, curve: curve.param.name, d, publicKey: derived };
  }
  if (kty === "OKP") {
    const crv = str("crv") as OkpAlg | undefined;
    const x = str("x");
    if (!crv || !OKP[crv] || !x) throw new Error("OKP JWK needs crv (Ed25519, X25519, Ed448, or X448) and x.");
    const pub = b64urlToBytes(x);
    const d = str("d");
    if (!d) {
      if (pub.length !== OKP[crv].seed) throw new Error(`${crv} public keys are ${OKP[crv].seed} bytes.`);
      return { kind: "okp", publicOnly: true, alg: crv, publicKey: pub };
    }
    const key = okpFromSeed(crv, b64urlToBytes(d));
    if (!equalBytes(key.publicKey, pub)) throw new Error("JWK public key does not match d.");
    return key;
  }
  if (kty === "ML-DSA" || kty === "ML-KEM") {
    const alg = str("alg");
    const kind = kty === "ML-DSA" ? "mldsa" : "mlkem";
    const table = kind === "mldsa" ? DSA[alg as MlDsaParam] : KEM[alg as MlKemParam];
    if (!alg || !table) throw new Error(`${kty} JSON needs an alg such as ${kty === "ML-DSA" ? "ML-DSA-65" : "ML-KEM-768"}.`);
    const seedText = str("seed");
    const privText = str("priv");
    const pubText = str("pub");
    if (seedText) {
      const key = pqFromSeed(kind, alg as MlDsaParam & MlKemParam, b64urlToBytes(seedText));
      if (pubText && !equalBytes(key.publicKey, b64urlToBytes(pubText))) throw new Error("JSON public key does not match the seed.");
      return key;
    }
    if (privText) {
      const expanded = b64urlToBytes(privText);
      if (expanded.length !== table.impl.lengths.secretKey) throw new Error("Expanded key has the wrong length.");
      const publicKey = table.impl.getPublicKey(expanded);
      if (pubText && !equalBytes(publicKey, b64urlToBytes(pubText))) throw new Error("JSON public key does not match priv.");
      return { kind, publicOnly: false, param: alg as MlDsaParam & MlKemParam, expanded, publicKey };
    }
    if (!pubText) throw new Error(`${kty} JSON needs pub, seed, or priv.`);
    return pqPublic(kind, alg as MlDsaParam & MlKemParam, b64urlToBytes(pubText));
  }
  throw new Error("JSON key must have kty RSA, EC, OKP, ML-DSA, or ML-KEM.");
}

function padLeft(bytes: Uint8Array, len: number): Uint8Array {
  if (bytes.length > len) throw new Error("Value is longer than the field.");
  if (bytes.length === len) return bytes;
  const out = new Uint8Array(len);
  out.set(bytes, len - bytes.length);
  return out;
}

function concatParts(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function decodeLoose(compact: string): Uint8Array {
  const bare = compact.replace(/^0x/i, "");
  if (/^[0-9a-fA-F]+$/.test(bare) && bare.length % 2 === 0) return hexToBytes(bare);
  if (/^[A-Za-z0-9_-]+={0,2}$/.test(compact)) {
    try {
      return compact.includes("-") || compact.includes("_") ? b64urlToBytes(compact) : b64ToBytes(compact);
    } catch {
      // Fall through.
    }
  }
  throw new Error("Raw input must be hex, Base64, or Base64url.");
}

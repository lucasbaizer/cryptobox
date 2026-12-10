import { bytesToB64, b64ToBytes, concat, equalBytes, fromBe, utf8 } from "./bytes";
import { curveByName } from "./curves";
import type { KeyMaterial } from "./keys";
import { ed25519_public_key } from "./pkg/libcryptobox.js";
import { decodePem, encodePem } from "./pem";

const MAGIC = utf8("openssh-key-v1\0");
const PUBLIC_TYPES = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"] as const;

const SSH_CURVE: Record<string, string> = {
  secp256r1: "nistp256",
  secp384r1: "nistp384",
  secp521r1: "nistp521",
};

const CURVE_NAME: Record<string, string> = {
  nistp256: "secp256r1",
  nistp384: "secp384r1",
  nistp521: "secp521r1",
};

export type OpenSshPrivate =
  | { encrypted: true; cipher: string }
  | { encrypted: false; key: KeyMaterial };

export function opensshAvailable(key: KeyMaterial): boolean {
  if (key.kind === "okp") return key.alg === "Ed25519";
  if (key.kind === "rsa") return true;
  if (key.kind === "ec") return key.curve in SSH_CURVE;
  return false;
}

export function opensshPrivateAvailable(key: KeyMaterial): boolean {
  if (!opensshAvailable(key) || key.publicOnly) return false;
  if (key.kind === "rsa") return key.d !== undefined && key.p !== undefined && key.q !== undefined && key.qi !== undefined;
  if (key.kind === "okp") return key.seed !== undefined;
  if (key.kind === "ec") return key.d !== undefined;
  return false;
}

export function isOpenSshPublic(text: string): boolean {
  const line = keyLine(text);
  if (!line) return false;
  const type = line.split(/\s+/)[0];
  return (PUBLIC_TYPES as readonly string[]).includes(type);
}

export function readOpenSshPrivate(text: string): OpenSshPrivate {
  const { label, der } = decodePem(text);
  if (label !== "OPENSSH PRIVATE KEY") throw new Error("Not an OpenSSH private key.");
  const cursor = new Cursor(der);
  const magic = cursor.take(MAGIC.length);
  if (!equalBytes(magic, MAGIC)) throw new Error("OpenSSH private key is not valid.");
  const cipher = cursor.text();
  const kdf = cursor.text();
  cursor.str();
  if (cipher !== "none" || kdf !== "none") return { encrypted: true, cipher };
  const count = cursor.u32();
  if (count !== 1) throw new Error("OpenSSH private keys with more than one key are not supported.");
  const pub = cursor.str();
  const secret = cursor.str();
  if (cursor.remaining() !== 0) throw new Error("OpenSSH private key has trailing data.");
  return { encrypted: false, key: parsePrivate(secret, pub) };
}

export function parseOpenSshPrivate(text: string): KeyMaterial {
  const read = readOpenSshPrivate(text);
  if (read.encrypted) throw new Error("Encrypted OpenSSH private keys are not supported. Decrypt the key before importing.");
  return read.key;
}

export function parseOpenSshPublic(text: string): KeyMaterial {
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
  if (lines.length !== 1) throw new Error("Paste one OpenSSH public key.");
  const [type, body] = lines[0].split(/\s+/);
  if (!body || !(PUBLIC_TYPES as readonly string[]).includes(type)) throw new Error(`Unsupported OpenSSH key type ${type}.`);
  let blob: Uint8Array;
  try {
    blob = b64ToBytes(body);
  } catch {
    throw new Error("OpenSSH public key is not valid Base64.");
  }
  const key = parsePublicBlob(blob);
  if (publicType(key) !== type) throw new Error("OpenSSH public key type does not match its contents.");
  return key;
}

export function encodeOpenSshPrivate(key: KeyMaterial): string {
  const pub = publicBlob(key);
  const secret = privateBody(key);
  const body = concat(MAGIC, sshText("none"), sshText("none"), sshString(new Uint8Array()), u32(1), sshString(pub), sshString(secret));
  return encodePem("OPENSSH PRIVATE KEY", body);
}

export function encodeOpenSshPublic(key: KeyMaterial): string {
  const pub = publicBlob(key);
  return `${publicType(key)} ${bytesToB64(pub)}\n`;
}

function publicType(key: KeyMaterial): string {
  if (key.kind === "okp" && key.alg === "Ed25519") return "ssh-ed25519";
  if (key.kind === "rsa") return "ssh-rsa";
  if (key.kind === "ec" && key.curve in SSH_CURVE) return `ecdsa-sha2-${SSH_CURVE[key.curve]}`;
  throw new Error("This key has no OpenSSH encoding.");
}

function publicBlob(key: KeyMaterial): Uint8Array {
  if (key.kind === "okp" && key.alg === "Ed25519") {
    return concat(sshText("ssh-ed25519"), sshString(key.publicKey));
  }
  if (key.kind === "rsa") return concat(sshText("ssh-rsa"), sshMpint(key.e), sshMpint(key.n));
  if (key.kind === "ec" && key.curve in SSH_CURVE) {
    const name = SSH_CURVE[key.curve];
    const point = curveByName(key.curve).uncompress(key.publicKey);
    return concat(sshText(`ecdsa-sha2-${name}`), sshText(name), sshString(point));
  }
  throw new Error("This key has no OpenSSH encoding.");
}

function privateBody(key: KeyMaterial): Uint8Array {
  let inner: Uint8Array;
  if (key.kind === "okp" && key.alg === "Ed25519" && key.seed) {
    inner = concat(sshText("ssh-ed25519"), sshString(key.publicKey), sshString(concat(key.seed, key.publicKey)), sshText(""));
  } else if (key.kind === "rsa" && key.d !== undefined && key.p !== undefined && key.q !== undefined && key.qi !== undefined) {
    inner = concat(
      sshText("ssh-rsa"),
      sshMpint(key.n),
      sshMpint(key.e),
      sshMpint(key.d),
      sshMpint(key.qi),
      sshMpint(key.p),
      sshMpint(key.q),
      sshText(""),
    );
  } else if (key.kind === "ec" && key.d !== undefined && key.curve in SSH_CURVE) {
    const name = SSH_CURVE[key.curve];
    const point = curveByName(key.curve).uncompress(key.publicKey);
    inner = concat(sshText(`ecdsa-sha2-${name}`), sshText(name), sshString(point), sshMpint(key.d), sshText(""));
  } else {
    throw new Error("This key has no OpenSSH private encoding.");
  }
  const body = concat(u32(0), u32(0), inner);
  const padLen = (8 - (body.length % 8)) % 8;
  const pad = new Uint8Array(padLen);
  for (let i = 0; i < padLen; i++) pad[i] = i + 1;
  return concat(body, pad);
}

function parsePrivate(secret: Uint8Array, pub: Uint8Array): KeyMaterial {
  const body = new Cursor(secret);
  const check = body.u32();
  if (body.u32() !== check) throw new Error("OpenSSH private key check values do not match.");
  const key = parsePrivateInner(body);
  const pad = body.rest();
  for (let i = 0; i < pad.length; i++) {
    if (pad[i] !== i + 1) throw new Error("OpenSSH private key padding is not valid.");
  }
  if (secret.length % 8 !== 0) throw new Error("OpenSSH private key is not block aligned.");
  const advertised = parsePublicBlob(pub);
  if (!samePublic(key, advertised)) throw new Error("OpenSSH public key does not match the private key.");
  return key;
}

function parsePrivateInner(body: Cursor): KeyMaterial {
  const type = body.text();
  if (type === "ssh-ed25519") {
    const pub = body.str();
    const secret = body.str();
    body.text();
    if (pub.length !== 32 || secret.length !== 64) throw new Error("Ed25519 OpenSSH keys must be 32 and 64 bytes.");
    if (!equalBytes(secret.slice(32), pub)) throw new Error("Ed25519 OpenSSH secret does not contain its public key.");
    const derived = ed25519_public_key(secret.slice(0, 32));
    if (!equalBytes(derived, pub)) throw new Error("Ed25519 OpenSSH seed does not match its public key.");
    return { kind: "okp", publicOnly: false, alg: "Ed25519", seed: secret.slice(0, 32), publicKey: pub };
  }
  if (type === "ssh-rsa") {
    const n = body.mpint();
    const e = body.mpint();
    const d = body.mpint();
    const qi = body.mpint();
    const p = body.mpint();
    const q = body.mpint();
    body.text();
    if (p * q !== n) throw new Error("RSA modulus does not equal p × q.");
    return { kind: "rsa", publicOnly: false, n, e, d, p, q, dp: d % (p - 1n), dq: d % (q - 1n), qi };
  }
  if (type.startsWith("ecdsa-sha2-")) {
    const curveName = body.text();
    const point = body.str();
    const scalar = body.mpint();
    body.text();
    return ecPrivate(type, curveName, point, scalar);
  }
  throw new Error(`Unsupported OpenSSH key type ${type}.`);
}

function parsePublicBlob(blob: Uint8Array): KeyMaterial {
  const body = new Cursor(blob);
  const type = body.text();
  if (type === "ssh-ed25519") {
    const pub = body.str();
    if (body.remaining() !== 0) throw new Error("OpenSSH public key has trailing data.");
    if (pub.length !== 32) throw new Error("Ed25519 public keys are 32 bytes.");
    return { kind: "okp", publicOnly: true, alg: "Ed25519", publicKey: pub };
  }
  if (type === "ssh-rsa") {
    const e = body.mpint();
    const n = body.mpint();
    if (body.remaining() !== 0) throw new Error("OpenSSH public key has trailing data.");
    return { kind: "rsa", publicOnly: true, n, e };
  }
  if (type.startsWith("ecdsa-sha2-")) {
    const curveName = body.text();
    const point = body.str();
    if (body.remaining() !== 0) throw new Error("OpenSSH public key has trailing data.");
    return ecPublic(type, curveName, point);
  }
  throw new Error(`Unsupported OpenSSH key type ${type}.`);
}

function ecPrivate(type: string, curveName: string, point: Uint8Array, scalar: bigint): KeyMaterial {
  const curve = sshCurve(type, curveName);
  if (scalar <= 0n || scalar >= curve.param.n) throw new Error("EC scalar is outside 1..n-1.");
  const derived = curve.publicKey(scalar);
  if (!equalBytes(curve.uncompress(point), derived)) throw new Error("OpenSSH public key does not match the private scalar.");
  return { kind: "ec", publicOnly: false, curve: curve.param.name, d: scalar, publicKey: derived };
}

function ecPublic(type: string, curveName: string, point: Uint8Array): KeyMaterial {
  const curve = sshCurve(type, curveName);
  return { kind: "ec", publicOnly: true, curve: curve.param.name, publicKey: curve.uncompress(point) };
}

function sshCurve(type: string, curveName: string) {
  const curveId = CURVE_NAME[curveName];
  if (!curveId || type !== `ecdsa-sha2-${curveName}`) throw new Error(`Unsupported OpenSSH curve ${curveName}.`);
  return curveByName(curveId);
}

function samePublic(privateKey: KeyMaterial, publicKey: KeyMaterial): boolean {
  if (privateKey.kind !== publicKey.kind || privateKey.publicOnly || !publicKey.publicOnly) return false;
  if (privateKey.kind === "okp" && publicKey.kind === "okp") {
    return privateKey.alg === publicKey.alg && equalBytes(privateKey.publicKey, publicKey.publicKey);
  }
  if (privateKey.kind === "rsa" && publicKey.kind === "rsa") return privateKey.n === publicKey.n && privateKey.e === publicKey.e;
  if (privateKey.kind === "ec" && publicKey.kind === "ec") {
    return privateKey.curve === publicKey.curve && equalBytes(privateKey.publicKey, publicKey.publicKey);
  }
  return false;
}

function keyLine(text: string): string | null {
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
  return lines.length === 1 ? lines[0] : null;
}

class Cursor {
  private offset = 0;
  private readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  remaining(): number {
    return this.bytes.length - this.offset;
  }

  rest(): Uint8Array {
    return this.take(this.remaining());
  }

  take(n: number): Uint8Array {
    if (n < 0 || this.offset + n > this.bytes.length) throw new Error("OpenSSH key is truncated.");
    const out = this.bytes.slice(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  u32(): number {
    const b = this.take(4);
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  }

  str(): Uint8Array {
    return this.take(this.u32());
  }

  text(): string {
    return new TextDecoder().decode(this.str());
  }

  mpint(): bigint {
    const body = this.str();
    if (body.length === 0) return 0n;
    if (body[0] & 0x80) throw new Error("OpenSSH integer is negative.");
    return fromBe(body);
  }
}

function u32(n: number): Uint8Array {
  return Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

function sshString(data: Uint8Array): Uint8Array {
  return concat(u32(data.length), data);
}

function sshText(text: string): Uint8Array {
  return sshString(utf8(text));
}

function sshMpint(n: bigint): Uint8Array {
  if (n < 0n) throw new Error("OpenSSH integer is negative.");
  if (n === 0n) return sshString(new Uint8Array());
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const raw = new Uint8Array(hex.length / 2);
  for (let i = 0; i < raw.length; i++) raw[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const body = raw[0] & 0x80 ? concat(Uint8Array.of(0), raw) : raw;
  return sshString(body);
}

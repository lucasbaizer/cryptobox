import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes } from "../src/crypto/bytes";
import { curveByName } from "../src/crypto/curves";
import { encodeKey } from "../src/crypto/keys";
import { signEcdsa, verifyEcdsa, type HashAlg, type SignatureResult } from "../src/crypto/verify";

const opensslHash: Record<HashAlg, string> = {
  "SHA-224": "sha224",
  "SHA-256": "sha256",
  "SHA-384": "sha384",
  "SHA-512": "sha512",
  "SHA3-224": "sha3-224",
  "SHA3-256": "sha3-256",
  "SHA3-384": "sha3-384",
  "SHA3-512": "sha3-512",
};

// RFC 6979 A.2.5, NIST P-256, message "sample".
const p256 = {
  d: BigInt("0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"),
  x: "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
  y: "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
  sha256: {
    r: "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
    s: "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
  },
  sha512: {
    r: "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00",
    s: "2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe",
  },
};

function field(report: SignatureResult, label: string): string {
  const found = report.fields.find((item) => item.label === label);
  if (!found) throw new Error(`Missing field ${label}`);
  return found.value;
}

function p256Key(): string {
  const curve = curveByName("secp256r1");
  return encodeKey({
    kind: "ec",
    publicOnly: false,
    curve: "secp256r1",
    d: p256.d,
    publicKey: curve.publicKey(p256.d),
  }, "sec1-pem");
}

function opensslAccepts(privatePem: string, hash: HashAlg, message: Uint8Array, signatureHex: string) {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-sign-"));
  try {
    const key = join(dir, "key.pem");
    const pub = join(dir, "pub.pem");
    const msg = join(dir, "msg");
    const sig = join(dir, "sig");
    writeFileSync(key, privatePem);
    writeFileSync(msg, message);
    writeFileSync(sig, hexToBytes(signatureHex));
    execFileSync("openssl", ["ec", "-in", key, "-pubout", "-out", pub]);
    execFileSync("openssl", ["dgst", `-${opensslHash[hash]}`, "-verify", pub, "-signature", sig, msg]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function opensslPrivate(curve: string): string {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-key-"));
  try {
    const key = join(dir, "key.pem");
    execFileSync("openssl", ["ecparam", "-name", curve, "-genkey", "-noout", "-out", key]);
    return readFileSync(key, "utf8");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("ECDSA signing", () => {
  const sample = new TextEncoder().encode("sample");

  it("matches the RFC 6979 P-256 SHA-256 vector", async () => {
    const curve = curveByName("secp256r1");
    const point = curve.publicKey(p256.d);
    expect(bytesToHex(point.subarray(1, 33))).toBe(p256.x);
    expect(bytesToHex(point.subarray(33))).toBe(p256.y);

    const pem = p256Key();
    const signed = await signEcdsa(pem, sample, "SHA-256", "rfc6979");
    expect(field(signed, "r")).toBe(p256.sha256.r);
    expect(field(signed, "s")).toBe(p256.sha256.s);
    expect(field(signed, "Nonce")).toBe("RFC 6979");
    expect(signed.summary).toBe("ECDSA secp256r1 signature");

    const again = await signEcdsa(pem, sample, "SHA-256", "rfc6979");
    expect(again.signatureHex).toBe(signed.signatureHex);
    const verdict = await verifyEcdsa(pem, signed.signatureHex, sample, "SHA-256");
    expect(verdict.valid).toBe(true);
    opensslAccepts(pem, "SHA-256", sample, signed.signatureHex);
  });

  it("matches the RFC 6979 P-256 SHA-512 vector", async () => {
    const pem = p256Key();
    const signed = await signEcdsa(pem, sample, "SHA-512", "rfc6979");
    expect(field(signed, "r")).toBe(p256.sha512.r);
    expect(field(signed, "s")).toBe(p256.sha512.s);
    opensslAccepts(pem, "SHA-512", sample, signed.signatureHex);
  });

  it("draws a fresh random nonce for each signature", async () => {
    const pem = opensslPrivate("secp256r1");
    const message = new TextEncoder().encode("cryptobox");
    const first = await signEcdsa(pem, message, "SHA-256", "random");
    const second = await signEcdsa(pem, message, "SHA-256", "random");
    expect(field(first, "Nonce")).toBe("random");
    expect(first.signatureHex).not.toBe(second.signatureHex);
    expect((await verifyEcdsa(pem, first.signatureHex, message, "SHA-256")).valid).toBe(true);
    expect((await verifyEcdsa(pem, second.signatureHex, message, "SHA-256")).valid).toBe(true);
    opensslAccepts(pem, "SHA-256", message, first.signatureHex);
    opensslAccepts(pem, "SHA-256", message, second.signatureHex);
  });

  it("signs with every SHA-3 hash", async () => {
    const pem = p256Key();
    const message = new TextEncoder().encode("cryptobox");
    for (const hash of ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"] as const) {
      const signed = await signEcdsa(pem, message, hash, "rfc6979");
      const again = await signEcdsa(pem, message, hash, "rfc6979");
      expect(again.signatureHex, hash).toBe(signed.signatureHex);
      expect(field(signed, "Hash")).toBe(hash);
      expect((await verifyEcdsa(pem, signed.signatureHex, message, hash)).valid, hash).toBe(true);
      expect((await verifyEcdsa(pem, signed.signatureHex, message, "SHA-256")).valid, hash).toBe(false);
      opensslAccepts(pem, hash, message, signed.signatureHex);
    }
  });

  it("signs secp256k1 and sect233r1", async () => {
    const message = new TextEncoder().encode("cryptobox");
    for (const curve of ["secp256k1", "sect233r1"]) {
      const pem = opensslPrivate(curve);
      const signed = await signEcdsa(pem, message, "SHA-256", "rfc6979");
      expect(field(signed, "Curve")).toBe(curve);
      expect((await verifyEcdsa(pem, signed.signatureHex, message, "SHA-256")).valid).toBe(true);
      opensslAccepts(pem, "SHA-256", message, signed.signatureHex);
    }
  });

  it("rejects a public key and a non-EC key", async () => {
    const curve = curveByName("secp256r1");
    const pub = encodeKey({
      kind: "ec",
      publicOnly: true,
      curve: "secp256r1",
      publicKey: curve.publicKey(2n),
    }, "spki-pem");
    const message = new TextEncoder().encode("cryptobox");
    await expect(signEcdsa(pub, message, "SHA-256", "random")).rejects.toThrow(/elliptic-curve private key/);
    const ed = execFileSync("openssl", ["genpkey", "-algorithm", "ED25519"], { encoding: "utf8" });
    await expect(signEcdsa(ed, message, "SHA-256", "rfc6979")).rejects.toThrow(/elliptic-curve private key/);
  });
});

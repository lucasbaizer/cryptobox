import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { asnInteger, intOf, parseDer, sequence } from "../src/crypto/asn1";
import { be, bytesToB64, bytesToHex } from "../src/crypto/bytes";
import { curveByName } from "../src/crypto/curves";
import { verifyEcdsa, type HashAlg } from "../src/crypto/verify";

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

function signed(curve: string, hash: HashAlg, message: Uint8Array, compressed = false) {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-ecdsa-"));
  try {
    const key = join(dir, "key.pem");
    const pub = join(dir, "pub.pem");
    const msg = join(dir, "msg");
    const sig = join(dir, "sig");
    execFileSync("openssl", ["ecparam", "-name", curve, "-genkey", "-noout", "-out", key]);
    execFileSync("openssl", ["ec", "-in", key, "-pubout", ...(compressed ? ["-conv_form", "compressed"] : []), "-out", pub]);
    writeFileSync(msg, message);
    execFileSync("openssl", ["dgst", `-${opensslHash[hash]}`, "-sign", key, "-out", sig, msg]);
    execFileSync("openssl", ["dgst", `-${opensslHash[hash]}`, "-verify", pub, "-signature", sig, msg]);
    return {
      publicKey: readFileSync(pub, "utf8"),
      privateKey: readFileSync(key, "utf8"),
      signature: new Uint8Array(readFileSync(sig)),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function rawSignature(der: Uint8Array, scalarBytes: number): Uint8Array {
  const root = parseDer(der);
  const out = new Uint8Array(scalarBytes * 2);
  out.set(be(intOf(root.children[0]), scalarBytes), 0);
  out.set(be(intOf(root.children[1]), scalarBytes), scalarBytes);
  return out;
}

describe("ECDSA verification", () => {
  const message = new TextEncoder().encode("cryptobox");

  it("accepts an OpenSSL secp256r1 SHA-256 signature", async () => {
    const sample = signed("secp256r1", "SHA-256", message);
    const report = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), message, "SHA-256");
    expect(report.valid).toBe(true);
    expect(report.summary).toBe("Valid ECDSA secp256r1 signature");
    expect(report.fields.find((field) => field.label === "Signature")?.value).toBe("DER");

    const altered = Uint8Array.from(message);
    altered[0] ^= 1;
    const rejected = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), altered, "SHA-256");
    expect(rejected.valid).toBe(false);
    expect(rejected.summary).toBe("Invalid ECDSA secp256r1 signature");
  });

  it("accepts Base64 DER, raw r||s, and a private key", async () => {
    const sample = signed("secp256r1", "SHA-256", message);
    const b64 = await verifyEcdsa(sample.publicKey, bytesToB64(sample.signature), message, "SHA-256");
    expect(b64.valid).toBe(true);

    const raw = rawSignature(sample.signature, curveByName("secp256r1").scalarBytes);
    const rawReport = await verifyEcdsa(sample.privateKey, bytesToHex(raw), message, "SHA-256");
    expect(rawReport.valid).toBe(true);
    expect(rawReport.fields.find((field) => field.label === "Signature")?.value).toBe("raw r||s");
    expect(rawReport.fields.find((field) => field.label === "Key")?.value).toBe("private key");
  });

  it("accepts a compressed public key", async () => {
    const sample = signed("secp256r1", "SHA-256", message, true);
    const report = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), message, "SHA-256");
    expect(report.valid).toBe(true);
  });

  it("truncates a SHA-512 digest to the secp256r1 order", async () => {
    const sample = signed("secp256r1", "SHA-512", message);
    const report = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), message, "SHA-512");
    expect(report.valid).toBe(true);
    const wrongHash = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), message, "SHA-256");
    expect(wrongHash.valid).toBe(false);
  });

  it("accepts OpenSSL signatures for every SHA-3 hash", async () => {
    for (const hash of ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"] as const) {
      const sample = signed("secp256r1", hash, message);
      const report = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), message, hash);
      expect(report.valid, hash).toBe(true);
      expect(report.fields.find((field) => field.label === "Hash")?.value).toBe(hash);
    }
  });

  it("accepts a digest shorter than the secp384r1 order", async () => {
    const sample = signed("secp384r1", "SHA-256", message);
    const report = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), message, "SHA-256");
    expect(report.valid).toBe(true);
  });

  it("verifies secp256k1 and sect233r1", async () => {
    for (const curve of ["secp256k1", "sect233r1"]) {
      const sample = signed(curve, "SHA-256", message);
      const report = await verifyEcdsa(sample.publicKey, bytesToHex(sample.signature), message, "SHA-256");
      expect(report.valid, curve).toBe(true);
    }
  });

  it("rejects a signature whose s is zero", async () => {
    const sample = signed("secp256r1", "SHA-256", message);
    const bogus = sequence([asnInteger(1n), asnInteger(0n)]);
    const report = await verifyEcdsa(sample.publicKey, bytesToHex(bogus), message, "SHA-256");
    expect(report.valid).toBe(false);
  });

  it("rejects a key that is not an elliptic curve", async () => {
    const pem = execFileSync("openssl", ["genpkey", "-algorithm", "ED25519"], { encoding: "utf8" });
    const sample = signed("secp256r1", "SHA-256", message);
    await expect(verifyEcdsa(pem, bytesToHex(sample.signature), message, "SHA-256")).rejects.toThrow(/elliptic-curve/);
  });
});

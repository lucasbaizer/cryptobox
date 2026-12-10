import { describe, expect, it } from "vitest";
import { bytesToB64, bytesToHex, hexToBytes } from "../src/crypto/bytes";
import { curveByName } from "../src/crypto/curves";
import { encodeKey, parseRawKey, type MlDsaParam } from "../src/crypto/keys";
import { signMlDsa, verifyMlDsa } from "../src/crypto/verify";

function keyPair(param: MlDsaParam, seedByte: number) {
  const seed = new Uint8Array(32);
  seed.fill(seedByte);
  const key = parseRawKey(bytesToHex(seed), { family: "mldsa", param, role: "seed" });
  return {
    privateKey: encodeKey(key, "pkcs8-pem"),
    publicKey: encodeKey(key, "spki-pem"),
  };
}

describe("ML-DSA signatures", () => {
  const message = new TextEncoder().encode("cryptobox");

  it("signs and verifies every parameter set", () => {
    for (const param of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      const keys = keyPair(param, 7);
      const first = signMlDsa(keys.privateKey, message);
      const second = signMlDsa(keys.privateKey, message);
      expect(first.summary, param).toBe(`${param} signature`);
      expect(first.signatureHex, param).not.toBe(second.signatureHex);
      expect(first.fields.find((field) => field.label === "Parameter")?.value).toBe(param);

      const fromPrivate = verifyMlDsa(keys.privateKey, first.signatureHex, message);
      expect(fromPrivate.valid, param).toBe(true);
      expect(fromPrivate.summary, param).toBe(`Valid ${param} signature`);
      expect(fromPrivate.fields.find((field) => field.label === "Key")?.value).toBe("private key");

      const fromPublic = verifyMlDsa(keys.publicKey, bytesToB64(hexToBytes(second.signatureHex)), message);
      expect(fromPublic.valid, param).toBe(true);
      expect(fromPublic.fields.find((field) => field.label === "Key")?.value).toBe("public key");

      const altered = Uint8Array.from(message);
      altered[0] ^= 1;
      expect(verifyMlDsa(keys.publicKey, first.signatureHex, altered).valid, param).toBe(false);
    }
  });

  it("rejects a signature from a different key", () => {
    const keys = keyPair("ML-DSA-44", 1);
    const other = keyPair("ML-DSA-44", 2);
    const signed = signMlDsa(keys.privateKey, message);
    expect(verifyMlDsa(other.publicKey, signed.signatureHex, message).valid).toBe(false);
  });

  it("rejects a public key, a short signature, and a non-ML-DSA key", () => {
    const keys = keyPair("ML-DSA-65", 3);
    expect(() => signMlDsa(keys.publicKey, message)).toThrow(/ML-DSA private key/);
    expect(() => verifyMlDsa(keys.publicKey, "", message)).toThrow(/Paste a signature/);
    expect(() => verifyMlDsa(keys.publicKey, "00", message)).toThrow(/signatures are/);

    const curve = curveByName("secp256r1");
    const ec = encodeKey({
      kind: "ec",
      publicOnly: false,
      curve: "secp256r1",
      d: 2n,
      publicKey: curve.publicKey(2n),
    }, "sec1-pem");
    expect(() => signMlDsa(ec, message)).toThrow(/ML-DSA private key/);
    expect(() => verifyMlDsa(ec, "00", message)).toThrow(/ML-DSA key/);
  });
});

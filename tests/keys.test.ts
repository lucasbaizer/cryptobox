import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { curveByName } from "../src/crypto/curves";
import {
  curveNames,
  encodeKey,
  generateKey,
  parseKey,
  parseRawKey,
  type EcKey,
  type KeyMaterial,
} from "../src/crypto/keys";
import { decodePem } from "../src/crypto/pem";

function openssl(args: string[], input?: string): string {
  return execFileSync("openssl", args, { encoding: "utf8", input });
}

function pubFromPem(pem: string, extra: string[] = []): Uint8Array {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-"));
  const file = join(dir, "key.pem");
  writeFileSync(file, pem);
  const out = openssl(["pkey", "-in", file, "-pubout", ...extra]);
  return decodePem(out).der;
}

function derEqual(key: KeyMaterial, format: string, opensslDer: Uint8Array) {
  expect(Buffer.from(decodePem(encodeKey(key, format)).der)).toEqual(Buffer.from(opensslDer));
}

describe("elliptic curves against OpenSSL", () => {
  for (const curve of curveNames()) {
    it(`derives ${curve.name} from scalar 2`, () => {
      const info = curveByName(curve.name);
      const key: EcKey = {
        kind: "ec",
        publicOnly: false,
        curve: curve.name,
        d: 2n,
        publicKey: info.publicKey(2n),
      };
      derEqual(key, "spki-pem", pubFromPem(encodeKey(key, "pkcs8-pem")));
      const again = parseKey(encodeKey(key, "sec1-pem"));
      expect(again).toMatchObject({ kind: "ec", curve: curve.name, d: 2n });
    });
  }

  it("derives binary points that need addition", () => {
    for (const curve of curveNames()) {
      if (curve.kind !== "binary") continue;
      const info = curveByName(curve.name);
      const key: EcKey = {
        kind: "ec",
        publicOnly: false,
        curve: curve.name,
        d: 0x12345n,
        publicKey: info.publicKey(0x12345n),
      };
      derEqual(key, "spki-pem", pubFromPem(encodeKey(key, "pkcs8-pem")));
      const compressed = encodeKey(key, "spki-compressed-pem");
      const opensslCompressed = openssl(["ec", "-pubout", "-conv_form", "compressed"], encodeKey(key, "sec1-pem"));
      expect(Buffer.from(decodePem(compressed).der)).toEqual(Buffer.from(decodePem(opensslCompressed).der));
      const parsed = parseKey(compressed);
      expect(parsed.kind === "ec" && Buffer.from(parsed.publicKey)).toEqual(Buffer.from(key.publicKey));
    }
  });

  it("round-trips a compressed secp256k1 point", () => {
    const info = curveByName("secp256k1");
    const key: EcKey = { kind: "ec", publicOnly: false, curve: "secp256k1", d: 0x12345n, publicKey: info.publicKey(0x12345n) };
    const compressed = encodeKey(key, "spki-compressed-pem");
    const parsed = parseKey(compressed);
    expect(parsed.kind === "ec" && Buffer.from(parsed.publicKey)).toEqual(Buffer.from(key.publicKey));
    const opensslCompressed = openssl(["ec", "-pubout", "-conv_form", "compressed"], encodeKey(key, "sec1-pem"));
    expect(Buffer.from(decodePem(opensslCompressed).der)).toEqual(Buffer.from(decodePem(compressed).der));
  });
});

describe("Edwards, Montgomery, RSA, and post-quantum", () => {
  it.each(["Ed25519", "X25519", "Ed448", "X448"] as const)("matches OpenSSL for %s", async (alg) => {
    const key = await generateKey({ family: "okp", alg });
    derEqual(key, "spki-pem", pubFromPem(encodeKey(key, "pkcs8-pem")));
    const parsed = parseKey(encodeKey(key, "pkcs8-pem"));
    expect(parsed).toMatchObject({ kind: "okp", alg });
    if (parsed.kind === "okp") expect(Buffer.from(parsed.publicKey)).toEqual(Buffer.from(key.publicKey));
  });

  it("reads an OpenSSL Ed25519 key", () => {
    const pem = openssl(["genpkey", "-algorithm", "ED25519"]);
    const key = parseKey(pem);
    derEqual(key, "spki-pem", pubFromPem(pem));
  });

  it("converts RSA between PKCS#8, PKCS#1, SPKI, and JWK", async () => {
    const key = await generateKey({ family: "rsa", bits: 2048, exponent: 65537 });
    derEqual(key, "spki-pem", pubFromPem(encodeKey(key, "pkcs8-pem")));
    const pkcs1 = parseKey(encodeKey(key, "pkcs1-pem"));
    expect(pkcs1).toMatchObject({ kind: "rsa", n: key.kind === "rsa" ? key.n : 0n });
    const jwk = parseKey(encodeKey(key, "jwk"));
    expect(jwk).toMatchObject({ kind: "rsa", publicOnly: false });
    const pub = parseKey(encodeKey(key, "pkcs1-pub-pem"));
    expect(pub).toMatchObject({ kind: "rsa", publicOnly: true });
    expect(encodeKey(key, "pkcs8-pem-b64")).toBeTruthy();
  });

  it.each(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const)("round-trips %s seed and expanded forms", async (param) => {
    const key = await generateKey({ family: "mldsa", param });
    for (const format of ["pkcs8-pem", "pkcs8-expanded-pem", "pkcs8-both-pem", "jwk"]) {
      const parsed = parseKey(encodeKey(key, format));
      expect(parsed.kind === "mldsa" && Buffer.from(parsed.publicKey)).toEqual(Buffer.from(key.publicKey));
    }
    const fromSeed = parseRawKey(encodeKey(key, "raw-priv-hex"), { family: "mldsa", param, role: "seed" });
    expect(fromSeed.kind === "mldsa" && Buffer.from(fromSeed.publicKey)).toEqual(Buffer.from(key.publicKey));
    const spki = parseKey(encodeKey(key, "spki-pem"));
    expect(spki).toMatchObject({ kind: "mldsa", publicOnly: true, param });
  });

  it.each(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const)("round-trips %s", async (param) => {
    const key = await generateKey({ family: "mlkem", param });
    const parsed = parseKey(encodeKey(key, "pkcs8-both-der-b64"));
    expect(parsed.kind === "mlkem" && Buffer.from(parsed.publicKey)).toEqual(Buffer.from(key.publicKey));
    const fromExpanded = parseRawKey(encodeKey(key, "raw-expanded-hex"), { family: "mlkem", param, role: "expanded" });
    expect(fromExpanded.kind === "mlkem" && Buffer.from(fromExpanded.publicKey)).toEqual(Buffer.from(key.publicKey));
  });
});

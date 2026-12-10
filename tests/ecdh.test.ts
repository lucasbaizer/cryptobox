import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { bytesToHex } from "../src/crypto/bytes";
import { deriveSharedSecret } from "../src/crypto/exchange";
import { encodeKey, generateKey } from "../src/crypto/keys";

function opensslSecret(privatePem: string, peerPem: string): string {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-ecdh-"));
  try {
    const key = join(dir, "key.pem");
    const peer = join(dir, "peer.pem");
    const out = join(dir, "secret.bin");
    writeFileSync(key, privatePem);
    writeFileSync(peer, peerPem);
    execFileSync("openssl", ["pkeyutl", "-derive", "-inkey", key, "-peerkey", peer, "-out", out]);
    return bytesToHex(readFileSync(out));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function pair(kind: "ec" | "x" | "x448" | "binary" | "k1", curve = "secp256r1") {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-ecdh-"));
  try {
    const a = join(dir, "a.pem");
    const b = join(dir, "b.pem");
    const apub = join(dir, "a.pub.pem");
    const bpub = join(dir, "b.pub.pem");
    if (kind === "x") {
      execFileSync("openssl", ["genpkey", "-algorithm", "X25519", "-out", a]);
      execFileSync("openssl", ["genpkey", "-algorithm", "X25519", "-out", b]);
    } else if (kind === "x448") {
      execFileSync("openssl", ["genpkey", "-algorithm", "X448", "-out", a]);
      execFileSync("openssl", ["genpkey", "-algorithm", "X448", "-out", b]);
    } else if (kind === "binary" || kind === "k1") {
      execFileSync("openssl", ["ecparam", "-name", curve, "-genkey", "-noout", "-out", a]);
      execFileSync("openssl", ["ecparam", "-name", curve, "-genkey", "-noout", "-out", b]);
    } else {
      execFileSync("openssl", ["genpkey", "-algorithm", "EC", "-pkeyopt", `ec_paramgen_curve:${curve}`, "-out", a]);
      execFileSync("openssl", ["genpkey", "-algorithm", "EC", "-pkeyopt", `ec_paramgen_curve:${curve}`, "-out", b]);
    }
    execFileSync("openssl", ["pkey", "-in", a, "-pubout", "-out", apub]);
    execFileSync("openssl", ["pkey", "-in", b, "-pubout", "-out", bpub]);
    return {
      a: readFileSync(a, "utf8"),
      b: readFileSync(b, "utf8"),
      aPub: readFileSync(apub, "utf8"),
      bPub: readFileSync(bpub, "utf8"),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function secretOf(privateKey: string, peer: string): string {
  return deriveSharedSecret(privateKey, peer).secretHex;
}

describe("ECDH", () => {
  it("matches OpenSSL for SECG curves, X25519, and X448", () => {
    const cases = [
      pair("ec", "P-256"),
      pair("ec", "P-384"),
      pair("ec", "P-521"),
      pair("k1", "secp256k1"),
      pair("binary", "sect233r1"),
      pair("x"),
      pair("x448"),
    ];
    for (const keys of cases) {
      const forward = secretOf(keys.a, keys.bPub);
      const back = secretOf(keys.b, keys.aPub);
      expect(forward).toBe(back);
      expect(forward).toBe(opensslSecret(keys.a, keys.bPub));
      expect(back).toBe(opensslSecret(keys.b, keys.aPub));
      expect(secretOf(keys.a, keys.b)).toBe(forward);
    }
  });

  it("rejects a public local key, a mismatched curve, and Ed25519", async () => {
    const keys = pair("ec", "P-256");
    const other = pair("ec", "P-384");
    expect(() => deriveSharedSecret(keys.aPub, keys.bPub)).toThrow(/private key/);
    expect(() => deriveSharedSecret(keys.a, other.bPub)).toThrow(/same curve/);
    const ed = await generateKey({ family: "okp", alg: "Ed25519" });
    expect(() => deriveSharedSecret(encodeKey(ed, "pkcs8-pem"), keys.bPub)).toThrow(/private key/);
    const x = pair("x");
    expect(() => deriveSharedSecret(x.a, keys.bPub)).toThrow(/both be X25519/);
  });
});

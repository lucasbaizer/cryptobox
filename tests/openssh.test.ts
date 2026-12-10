import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { analyze } from "../src/crypto/analyze";
import { bytesToHex } from "../src/crypto/bytes";
import { encodeKey, generateKey, parseKey, type KeyMaterial } from "../src/crypto/keys";

function b64(line: string): string {
  return line.trim().split(/\s+/)[1];
}

function publicId(key: KeyMaterial): string {
  if (key.kind === "rsa") return `${key.n.toString(16)}:${key.e}`;
  if (key.kind === "ec") return `${key.curve}:${bytesToHex(key.publicKey)}`;
  if (key.kind === "okp") return `${key.alg}:${bytesToHex(key.publicKey)}`;
  return bytesToHex(key.publicKey);
}

function sshPublicFromPrivate(pem: string): string {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-ssh-"));
  try {
    const key = join(dir, "key");
    writeFileSync(key, pem);
    chmodSync(key, 0o600);
    return execFileSync("ssh-keygen", ["-y", "-f", key], { encoding: "utf8" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function generated(type: string, bits?: string) {
  const dir = mkdtempSync(join(tmpdir(), "cryptobox-ssh-"));
  try {
    const key = join(dir, "key");
    const args = ["-q", "-t", type, "-f", key, "-N", "", "-C", "cryptobox"];
    if (bits) args.push("-b", bits);
    execFileSync("ssh-keygen", args);
    return { privateKey: readFileSync(key, "utf8"), publicKey: readFileSync(`${key}.pub`, "utf8") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("OpenSSH keys", () => {
  it("round-trips Ed25519, RSA, and NIST ECDSA through ssh-keygen", () => {
    const samples = [
      generated("ed25519"),
      generated("rsa", "2048"),
      generated("ecdsa", "256"),
      generated("ecdsa", "384"),
      generated("ecdsa", "521"),
    ];
    for (const sample of samples) {
      const key = parseKey(sample.privateKey);
      expect(key.publicOnly).toBe(false);
      expect(b64(encodeKey(key, "openssh-pub"))).toBe(b64(sample.publicKey));
      const rewritten = encodeKey(key, "openssh-priv");
      expect(b64(sshPublicFromPrivate(rewritten))).toBe(b64(sample.publicKey));
      const again = parseKey(rewritten);
      expect(publicId(again)).toBe(publicId(key));
      const pub = parseKey(sample.publicKey);
      expect(pub.publicOnly).toBe(true);
      expect(publicId(pub)).toBe(publicId(key));
    }
  });

  it("writes an Ed25519 key ssh-keygen can read", async () => {
    const key = await generateKey({ family: "okp", alg: "Ed25519" });
    const pem = encodeKey(key, "openssh-priv");
    expect(pem).toContain("-----BEGIN OPENSSH PRIVATE KEY-----");
    expect(b64(sshPublicFromPrivate(pem))).toBe(b64(encodeKey(key, "openssh-pub")));
    const back = parseKey(pem);
    expect(back.kind === "okp" && back.seed && key.kind === "okp" && key.seed && bytesToHex(back.seed)).toBe(key.kind === "okp" && key.seed ? bytesToHex(key.seed) : "");
  });

  it("names encrypted OpenSSH keys and leaves them encrypted", () => {
    const dir = mkdtempSync(join(tmpdir(), "cryptobox-ssh-"));
    try {
      const key = join(dir, "key");
      execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-f", key, "-N", "secret", "-C", "cryptobox"]);
      const pem = readFileSync(key, "utf8");
      const reading = analyze(pem);
      expect(reading.summary).toBe("PEM-encoded encrypted OpenSSH private key");
      expect(reading.fields.find((field) => field.label === "Cipher")?.value).toBe("aes256-ctr");
      expect(() => parseKey(pem)).toThrow(/Encrypted OpenSSH/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("describes an OpenSSH public key", () => {
    const sample = generated("ed25519");
    const reading = analyze(sample.publicKey);
    expect(reading.summary).toBe("OpenSSH Ed25519 public key");
    expect(reading.fields.find((field) => field.label === "Format")?.value).toBe("OpenSSH");
  });

  it("does not offer OpenSSH for curves and algorithms it cannot represent", async () => {
    const k1 = await generateKey({ family: "ec", curve: "secp256k1" });
    const x = await generateKey({ family: "okp", alg: "X25519" });
    expect(() => encodeKey(k1, "openssh-pub")).toThrow(/does not apply/);
    expect(() => encodeKey(x, "openssh-priv")).toThrow(/does not apply/);
  });
});

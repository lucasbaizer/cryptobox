import { describe, expect, it } from "vitest";
import { analyze } from "../src/crypto/analyze";
import { bytesToB64, bytesToHex } from "../src/crypto/bytes";
import { encodeKey, generateKey } from "../src/crypto/keys";

function field(summary: ReturnType<typeof analyze>, label: string): string {
  const found = summary.fields.find((item) => item.label === label) ?? summary.fields.find((item) => item.label.startsWith(label));
  if (!found) throw new Error(`Missing field ${label}`);
  return found.value;
}

describe("analyze", () => {
  it("names a PEM PKCS #8 Ed25519 key and shows its seed", async () => {
    const key = await generateKey({ family: "okp", alg: "Ed25519" });
    if (key.kind !== "okp" || !key.seed) throw new Error("expected a seed");
    const report = analyze(encodeKey(key, "pkcs8-pem"));
    expect(report.summary).toBe("PEM-encoded PKCS #8 Ed25519 private key");
    expect(field(report, "Private key")).toBe(bytesToHex(key.seed));
    expect(field(report, "Public key (derived)")).toBe(bytesToHex(key.publicKey));
    expect(field(report, "OID")).toBe("1.3.101.112");
    expect(field(report, "PEM label")).toBe("PRIVATE KEY");
  });

  it("names hex, Base64, and JWK encodings", async () => {
    const key = await generateKey({ family: "okp", alg: "X25519" });
    expect(analyze(encodeKey(key, "pkcs8-der-hex")).summary).toBe("Hex-encoded PKCS #8 X25519 private key");
    expect(analyze(encodeKey(key, "spki-der-b64")).summary).toBe("Base64-encoded SPKI X25519 public key");
    expect(analyze(encodeKey(key, "jwk")).summary).toBe("JWK X25519 private key");
    const wrapped = bytesToB64(new TextEncoder().encode(encodeKey(key, "pkcs8-pem")));
    expect(analyze(wrapped).summary).toBe("Base64-wrapped PEM-encoded PKCS #8 X25519 private key");
  });

  it("names SEC1, SPKI, and PKCS #1", async () => {
    const generated = await generateKey({ family: "ec", curve: "secp256r1" });
    expect(analyze(encodeKey(generated, "sec1-pem")).summary).toBe("PEM-encoded SEC1 secp256r1 private key");
    expect(analyze(encodeKey(generated, "spki-pem")).summary).toBe("PEM-encoded SPKI secp256r1 public key");
    const rsa = await generateKey({ family: "rsa", bits: 2048, exponent: 65537 });
    expect(analyze(encodeKey(rsa, "pkcs1-pem")).summary).toBe("PEM-encoded PKCS #1 RSA private key");
    expect(analyze(encodeKey(rsa, "pkcs8-pem")).summary).toBe("PEM-encoded PKCS #8 RSA private key");
    expect(field(analyze(encodeKey(rsa, "pkcs1-pub-pem")), "Public exponent")).toBe("65537");
  });

  it("identifies an encrypted PEM without decrypting it", () => {
    const report = analyze("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMII=\n-----END ENCRYPTED PRIVATE KEY-----\n");
    expect(report.summary).toBe("PEM-encoded encrypted PKCS #8 private key");
    expect(field(report, "Note")).toMatch(/encrypted/);
  });

  it("shows the DER body of a certificate PEM", () => {
    const body = bytesToB64(Uint8Array.of(0x30, 0x00));
    const report = analyze(`-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`);
    expect(report.summary).toBe("PEM-encoded X.509 certificate");
    expect(field(report, "DER")).toBe("3000");
  });
});

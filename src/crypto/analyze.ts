import { parseDer } from "./asn1";
import { b64ToBytes, bytesToHex, hexToBytes } from "./bytes";
import { algorithmOid, parseKey, type KeyMaterial } from "./keys";
import { isOpenSshPublic, readOpenSshPrivate } from "./openssh";
import { decodePem } from "./pem";

export type AnalysisField = { label: string; value: string; mono?: boolean; copyable?: boolean; };

export type Analysis = {
  summary: string;
  fields: AnalysisField[];
};

const PEM_CONTAINER: Record<string, string> = {
  "PRIVATE KEY": "PKCS #8",
  "PUBLIC KEY": "SPKI",
  "RSA PRIVATE KEY": "PKCS #1",
  "RSA PUBLIC KEY": "PKCS #1",
  "EC PRIVATE KEY": "SEC1",
};

const PEM_OBJECT: Record<string, string> = {
  CERTIFICATE: "X.509 certificate",
  "X509 CRL": "X.509 certificate revocation list",
  "CERTIFICATE REQUEST": "PKCS #10 certificate request",
  "NEW CERTIFICATE REQUEST": "PKCS #10 certificate request",
};

export function analyze(text: string): Analysis {
  const trimmed = text.trim();
  if (!trimmed) throw new Error("Paste a cryptographic object first.");
  const unwrapped = unwrapBase64Pem(trimmed);
  const source = unwrapped ?? trimmed;
  const wrapped = unwrapped !== null;

  if (source.includes("-----BEGIN ")) return analyzePem(source, wrapped);
  if (source.startsWith("{")) return analyzeParsed(source, "JWK", "JWK", false);
  if (isOpenSshPublic(source)) return analyzeParsed(source, "OpenSSH", "OpenSSH", false);
  return analyzeDerText(source);
}

function analyzePem(text: string, wrapped: boolean): Analysis {
  const label = pemLabel(text);
  if (label === "OPENSSH PRIVATE KEY") {
    const read = readOpenSshPrivate(text);
    if (read.encrypted) {
      return {
        summary: prefix(wrapped, "PEM-encoded encrypted OpenSSH private key"),
        fields: [
          { label: "Encoding", value: wrapped ? "Base64-wrapped PEM" : "PEM" },
          { label: "PEM label", value: label },
          { label: "Format", value: "OpenSSH" },
          { label: "Cipher", value: read.cipher },
          { label: "Note", value: "The private key is encrypted. Cryptobox does not decrypt it." },
        ],
      };
    }
    return analyzeParsed(text, "PEM", "OpenSSH", wrapped, label);
  }
  if (label === "ENCRYPTED PRIVATE KEY") {
    return {
      summary: prefix(wrapped, "PEM-encoded encrypted PKCS #8 private key"),
      fields: [
        { label: "Encoding", value: wrapped ? "Base64-wrapped PEM" : "PEM" },
        { label: "PEM label", value: label },
        { label: "Format", value: "PKCS #8" },
        { label: "Note", value: "The private key is encrypted. Cryptobox does not decrypt it." },
      ],
    };
  }
  const container = PEM_CONTAINER[label];
  if (!container) {
    const { der } = decodePem(text);
    const named = PEM_OBJECT[label] ?? label;
    return {
      summary: prefix(wrapped, `PEM-encoded ${named}`),
      fields: [
        { label: "Encoding", value: wrapped ? "Base64-wrapped PEM" : "PEM" },
        { label: "PEM label", value: label },
        { label: "DER length", value: `${der.length} bytes` },
        { label: "DER", value: bytesToHex(der), mono: true },
      ],
    };
  }
  return analyzeParsed(text, wrapped ? "Base64-wrapped PEM" : "PEM", container, wrapped, label);
}

function analyzeDerText(text: string): Analysis {
  const compact = text.replace(/\s+/g, "");
  const hexBody = compact.replace(/^0x/i, "");
  if (/^(0x)?[0-9a-fA-F]+$/.test(compact) && hexBody.length % 2 === 0) {
    try {
      const der = hexToBytes(compact);
      const container = derContainer(der);
      if (container) return analyzeParsed(text, "hex", container, false);
    } catch {
      // Hex that is not a key may still be Base64. Fall through.
    }
  }
  try {
    const der = b64ToBytes(compact);
    const container = derContainer(der);
    if (container) return analyzeParsed(text, "Base64", container, false);
  } catch {
    // Not Base64 either.
  }
  throw new Error("Could not tell what this is. PEM, DER (hex or Base64), JWK, and OpenSSH are recognized.");
}

function analyzeParsed(text: string, encoding: string, container: string, wrapped: boolean, pemLabelText?: string): Analysis {
  const key = parseKey(text);
  const algorithm = algorithmName(key);
  const role = key.publicOnly ? "public" : "private";
  const summary = container === "JWK"
    ? `JWK ${algorithm} ${role} key`
    : container === "OpenSSH" && encoding === "OpenSSH"
      ? `OpenSSH ${algorithm} ${role} key`
      : prefix(wrapped, `${encodingPhrase(encoding)}-encoded ${container} ${algorithm} ${role} key`);
  const fields: AnalysisField[] = [
    { label: "Encoding", value: encoding === "hex" ? "hex" : encoding === "Base64" ? "Base64" : encoding },
    { label: "Format", value: container },
  ];
  if (pemLabelText) fields.push({ label: "PEM label", value: pemLabelText });
  fields.push({ label: "Algorithm", value: algorithm });
  fields.push({ label: "OID", value: algorithmOid(key), mono: true });
  fields.push({ label: "Role", value: `${role} key` });
  fields.push(...materialFields(key));
  return { summary, fields };
}

function materialFields(key: KeyMaterial): AnalysisField[] {
  if (key.kind === "rsa") {
    const bits = key.n.toString(16).length * 4;
    const fields: AnalysisField[] = [
      { label: "Modulus size", value: `${bits}-bit` },
      { label: "Modulus", value: hexInt(key.n), mono: true },
      { label: "Public exponent", value: key.e.toString() },
    ];
    if (key.d !== undefined) fields.push({ label: "Private exponent", value: hexInt(key.d), mono: true });
    if (key.p !== undefined) fields.push({ label: "Prime p", value: hexInt(key.p), mono: true });
    if (key.q !== undefined) fields.push({ label: "Prime q", value: hexInt(key.q), mono: true });
    if (key.dp !== undefined) fields.push({ label: "Exponent dP", value: hexInt(key.dp), mono: true });
    if (key.dq !== undefined) fields.push({ label: "Exponent dQ", value: hexInt(key.dq), mono: true });
    if (key.qi !== undefined) fields.push({ label: "Coefficient qInv", value: hexInt(key.qi), mono: true });
    return fields;
  }
  if (key.kind === "ec") {
    const fields: AnalysisField[] = [{ label: "Curve", value: key.curve }];
    if (key.d !== undefined) fields.push({ label: "Private scalar", value: hexInt(key.d), mono: true });
    fields.push(pointField(key.publicKey, key.publicOnly ? "Public key" : "Public key (derived)"));
    return fields;
  }
  if (key.kind === "okp") {
    const fields: AnalysisField[] = [];
    if (key.seed) fields.push(byteField("Private key", key.seed));
    fields.push(byteField(key.publicOnly ? "Public key" : "Public key (derived)", key.publicKey));
    return fields;
  }
  const fields: AnalysisField[] = [{ label: "Parameter set", value: key.param }];
  if (key.seed) fields.push(byteField("Seed", key.seed));
  if (key.expanded) fields.push(byteField(key.seed ? "Expanded private key (derived)" : "Expanded private key", key.expanded));
  fields.push(byteField(key.publicOnly ? "Public key" : "Public key (derived)", key.publicKey));
  return fields;
}

function pointField(point: Uint8Array, label: string): AnalysisField {
  const form = point[0] === 0x04 ? "uncompressed" : point[0] === 0x02 || point[0] === 0x03 ? "compressed" : "raw";
  return { label: `${label}, ${form}`, value: bytesToHex(point), mono: true };
}

function byteField(label: string, bytes: Uint8Array): AnalysisField {
  return { label: `${label} (${bytes.length} bytes)`, value: bytesToHex(bytes), mono: true };
}

function algorithmName(key: KeyMaterial): string {
  if (key.kind === "rsa") return "RSA";
  if (key.kind === "ec") return key.curve;
  if (key.kind === "okp") return key.alg;
  return key.param;
}

function derContainer(der: Uint8Array): string | undefined {
  let root;
  try {
    root = parseDer(der);
  } catch {
    return undefined;
  }
  if (root.cls !== 0 || root.tag !== 16) return undefined;
  const first = root.children[0];
  if (!first) return undefined;
  if (first.cls === 0 && first.tag === 16 && root.children[1]?.tag === 3) return "SPKI";
  if (first.cls !== 0 || first.tag !== 2) return undefined;
  const version = intOfSafe(first);
  const second = root.children[1];
  if (version === 0n && second?.tag === 16) return "PKCS #8";
  if (version === 1n && second?.tag === 16 && root.children[2]?.tag === 4) return "PKCS #8";
  if (version === 1n && second?.tag === 4) return "SEC1";
  if (version === 0n && second?.tag === 2) return "PKCS #1";
  if (root.children.length === 2 && second?.tag === 2) return "PKCS #1";
  return undefined;
}

function intOfSafe(node: { value: Uint8Array }): bigint | undefined {
  if (node.value.length === 0 || node.value[0] & 0x80) return undefined;
  let n = 0n;
  for (const b of node.value) n = (n << 8n) | BigInt(b);
  return n;
}

function pemLabel(text: string): string {
  const match = text.match(/-----BEGIN ([A-Z0-9 ]+)-----/);
  if (!match) throw new Error("No PEM block found.");
  return match[1];
}

function unwrapBase64Pem(text: string): string | null {
  const compact = text.replace(/\s+/g, "");
  if (compact.includes("-----BEGIN ") || compact.startsWith("{")) return null;
  if (!/^[A-Za-z0-9+/=]+$/.test(compact)) return null;
  try {
    const inner = new TextDecoder().decode(b64ToBytes(compact));
    if (inner.includes("-----BEGIN ")) return inner.trim();
  } catch {
    return null;
  }
  return null;
}

function encodingPhrase(encoding: string): string {
  if (encoding === "hex") return "Hex";
  if (encoding === "Base64") return "Base64";
  if (encoding === "Base64-wrapped PEM") return "Base64-wrapped PEM";
  return "PEM";
}

function prefix(wrapped: boolean, summary: string): string {
  if (!wrapped) return summary;
  return summary.replace(/^(PEM|Hex|Base64)-encoded/, "Base64-wrapped PEM");
}

function hexInt(n: bigint): string {
  const hex = n.toString(16);
  return hex.length % 2 ? `0${hex}` : hex;
}

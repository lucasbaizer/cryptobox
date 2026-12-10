import { b64ToBytes, bytesToB64 } from "./bytes";

export type PemBlock = { label: string; der: Uint8Array };

export function encodePem(label: string, der: Uint8Array): string {
  const body = bytesToB64(der);
  const lines: string[] = [];
  for (let i = 0; i < body.length; i += 64) lines.push(body.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

export function decodePem(text: string): PemBlock {
  const match = text.match(/-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\s]+)-----END \1-----/);
  if (!match) throw new Error("No PEM block found.");
  const label = match[1];
  if (label === "ENCRYPTED PRIVATE KEY") {
    throw new Error("Encrypted PEM is not supported. Decrypt it before importing.");
  }
  return { label, der: b64ToBytes(match[2]) };
}

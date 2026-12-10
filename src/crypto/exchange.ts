import type { AnalysisField } from "./analyze";
import { be, bitLength, bytesToB64, bytesToHex } from "./bytes";
import { curveByName } from "./curves";
import { parseKey, type KeyMaterial } from "./keys";
import { binary_ecdh, prime_ecdh, x25519, x448 } from "./pkg/libcryptobox.js";

export type Exchange = {
  summary: string;
  fields: AnalysisField[];
  secretHex: string;
};

export function deriveSharedSecret(privateText: string, peerText: string): Exchange {
  const mine = parseKey(privateText);
  const peer = parseKey(peerText);
  const secret = secretBytes(mine, peer);
  const secretHex = bytesToHex(secret);
  const name = algorithmName(mine);
  return {
    summary: `${name} shared secret`,
    secretHex,
    fields: [
      { label: "Algorithm", value: name },
      { label: "Length", value: `${secret.length} bytes` },
      { label: "Shared secret", value: secretHex, mono: true },
      { label: "Shared secret Base64", value: bytesToB64(secret), mono: true },
    ],
  };
}

function algorithmName(key: KeyMaterial): string {
  if (key.kind === "ec") return `ECDH ${key.curve}`;
  if (key.kind === "okp") return key.alg;
  return "ECDH";
}

function secretBytes(mine: KeyMaterial, peer: KeyMaterial): Uint8Array {
  if (mine.kind === "okp" && (mine.alg === "X25519" || mine.alg === "X448")) {
    if (mine.publicOnly || !mine.seed) throw new Error("ECDH needs an EC, X25519, or X448 private key.");
    if (peer.kind !== "okp" || peer.alg !== mine.alg) throw new Error(`ECDH keys must both be ${mine.alg}.`);
    return mine.alg === "X25519" ? x25519(mine.seed, peer.publicKey) : x448(mine.seed, peer.publicKey);
  }
  if (mine.kind !== "ec" || mine.publicOnly || mine.d === undefined) {
    throw new Error("ECDH needs an EC, X25519, or X448 private key.");
  }
  if (peer.kind !== "ec" || peer.curve !== mine.curve) throw new Error("ECDH keys must use the same curve.");
  const curve = curveByName(mine.curve);
  const params = [
    unsignedBytes(curve.param.p),
    unsignedBytes(curve.param.a),
    unsignedBytes(curve.param.b),
    unsignedBytes(curve.param.n),
    peer.publicKey,
    unsignedBytes(mine.d),
  ] as const;
  return curve.param.kind === "prime" ? prime_ecdh(...params) : binary_ecdh(...params);
}

function unsignedBytes(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array();
  return be(n, Math.ceil(bitLength(n) / 8));
}

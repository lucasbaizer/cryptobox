import {
  binary_decode,
  binary_encode,
  binary_multiply_g,
  prime_decode,
  prime_encode,
  prime_multiply_g,
} from "./pkg/libcryptobox.js";
import { be, bitLength, fromBe } from "./bytes";
import { CURVE_PARAMS, type CurveParam } from "./curve-params";

export type CurveInfo = {
  param: CurveParam;
  fieldBytes: number;
  scalarBytes: number;
  degree: number;
  publicKey(scalar: bigint, compressed?: boolean): Uint8Array;
  compress(uncompressed: Uint8Array): Uint8Array;
  uncompress(point: Uint8Array): Uint8Array;
};

const byName = new Map<string, CurveInfo>();
const byOid = new Map<string, CurveInfo>();

function unsignedBytes(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array();
  return be(n, Math.ceil(bitLength(n) / 8));
}

function build(param: CurveParam): CurveInfo {
  const degree = param.kind === "prime" ? bitLength(param.p) : bitLength(param.p) - 1;
  const fieldBytes = Math.ceil(degree / 8);
  const scalarBytes = Math.ceil(bitLength(param.n) / 8);
  if (param.kind === "prime") {
    return {
      param,
      fieldBytes,
      scalarBytes,
      degree,
      publicKey(scalar, compressed = false) {
        const point = prime_multiply_g(
          unsignedBytes(param.p),
          unsignedBytes(param.a),
          unsignedBytes(param.gx),
          unsignedBytes(param.gy),
          unsignedBytes(param.n),
          unsignedBytes(scalar),
        );
        try {
          return prime_encode(unsignedBytes(param.p), point.x, point.y, compressed);
        } finally {
          point.free();
        }
      },
      compress(uncompressed) {
        const point = prime_decode(unsignedBytes(param.p), unsignedBytes(param.a), unsignedBytes(param.b), uncompressed);
        try {
          return prime_encode(unsignedBytes(param.p), point.x, point.y, true);
        } finally {
          point.free();
        }
      },
      uncompress(point) {
        const decoded = prime_decode(unsignedBytes(param.p), unsignedBytes(param.a), unsignedBytes(param.b), point);
        try {
          return prime_encode(unsignedBytes(param.p), decoded.x, decoded.y, false);
        } finally {
          decoded.free();
        }
      },
    };
  }
  return {
    param,
    fieldBytes,
    scalarBytes,
    degree,
    publicKey(scalar, compressed = false) {
      const point = binary_multiply_g(
        unsignedBytes(param.p),
        unsignedBytes(param.a),
        unsignedBytes(param.b),
        unsignedBytes(param.gx),
        unsignedBytes(param.gy),
        unsignedBytes(param.n),
        unsignedBytes(scalar),
      );
      try {
        return binary_encode(unsignedBytes(param.p), point.x, point.y, compressed);
      } finally {
        point.free();
      }
    },
    compress(uncompressed) {
      const point = binary_decode(unsignedBytes(param.p), unsignedBytes(param.a), unsignedBytes(param.b), uncompressed);
      try {
        return binary_encode(unsignedBytes(param.p), point.x, point.y, true);
      } finally {
        point.free();
      }
    },
    uncompress(point) {
      const decoded = binary_decode(unsignedBytes(param.p), unsignedBytes(param.a), unsignedBytes(param.b), point);
      try {
        return binary_encode(unsignedBytes(param.p), decoded.x, decoded.y, false);
      } finally {
        decoded.free();
      }
    },
  };
}

for (const param of CURVE_PARAMS) {
  const info = build(param);
  byName.set(param.name, info);
  byOid.set(param.oid, info);
}

const ALIASES: Record<string, string> = {
  "P-192": "secp192r1",
  prime192v1: "secp192r1",
  "P-224": "secp224r1",
  "P-256": "secp256r1",
  prime256v1: "secp256r1",
  "P-384": "secp384r1",
  "P-521": "secp521r1",
};

export function curveByName(name: string): CurveInfo {
  const canonical = ALIASES[name] ?? name;
  const curve = byName.get(canonical);
  if (!curve) throw new Error(`Unknown curve ${name}.`);
  return curve;
}

export function curveByOid(oid: string): CurveInfo {
  const curve = byOid.get(oid);
  if (!curve) throw new Error(`No SECG curve is registered for OID ${oid}.`);
  return curve;
}

export function allCurves(): CurveInfo[] {
  return CURVE_PARAMS.map((p) => curveByName(p.name));
}

export function randomScalar(curve: CurveInfo): bigint {
  const bytes = scalarBytesRandom(curve.scalarBytes);
  let n = fromBe(bytes);
  const limit = curve.param.n;
  while (n === 0n || n >= limit) {
    n = fromBe(scalarBytesRandom(curve.scalarBytes));
  }
  return n;
}

function scalarBytesRandom(len: number): Uint8Array {
  const out = new Uint8Array(len);
  crypto.getRandomValues(out);
  return out;
}

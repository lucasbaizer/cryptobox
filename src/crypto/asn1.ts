import { concat } from "./bytes";

export type Asn = {
  cls: number;
  constructed: boolean;
  tag: number;
  value: Uint8Array;
  children: Asn[];
};

function lenBytes(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  const parts: number[] = [];
  let x = n;
  while (x > 0) {
    parts.push(x & 0xff);
    x >>= 8;
  }
  parts.reverse();
  return Uint8Array.of(0x80 | parts.length, ...parts);
}

export function tlv(tag: number, content: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(tag), lenBytes(content.length), content);
}

export function sequence(parts: Uint8Array[]): Uint8Array {
  return tlv(0x30, concat(...parts));
}

export function asnInteger(n: bigint): Uint8Array {
  if (n < 0n) throw new Error("Only non-negative INTEGER values are encoded.");
  if (n === 0n) return tlv(0x02, Uint8Array.of(0));
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const raw = new Uint8Array(hex.length / 2);
  for (let i = 0; i < raw.length; i++) raw[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const body = raw[0] & 0x80 ? concat(Uint8Array.of(0), raw) : raw;
  return tlv(0x02, body);
}

export function asnOid(oid: string): Uint8Array {
  const arcs = oid.split(".").map((p) => {
    if (!/^\d+$/.test(p)) throw new Error(`Bad OID ${oid}`);
    return Number(p);
  });
  if (arcs.length < 2) throw new Error(`Bad OID ${oid}`);
  const body: number[] = [40 * arcs[0] + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const chunk: number[] = [arc & 0x7f];
    let x = arc >> 7;
    while (x > 0) {
      chunk.push((x & 0x7f) | 0x80);
      x >>= 7;
    }
    while (chunk.length) body.push(chunk.pop() as number);
  }
  return tlv(0x06, Uint8Array.from(body));
}

export function octetString(bytes: Uint8Array): Uint8Array {
  return tlv(0x04, bytes);
}

export function bitString(payload: Uint8Array): Uint8Array {
  return tlv(0x03, concat(Uint8Array.of(0), payload));
}

export function asnNull(): Uint8Array {
  return tlv(0x05, new Uint8Array());
}

/** Explicit context-specific tag: constructed, wrapping an already-encoded TLV. */
export function explicit(tag: number, inner: Uint8Array): Uint8Array {
  return tlv(0xa0 | tag, inner);
}

/** Primitive context-specific tag. Used for the RFC 9881 / RFC 9935 seed CHOICE. */
export function implicitRaw(tag: number, bytes: Uint8Array): Uint8Array {
  return tlv(0x80 | tag, bytes);
}

function readLength(buf: Uint8Array, offset: number): { length: number; offset: number } {
  if (offset >= buf.length) throw new Error("Truncated DER.");
  const first = buf[offset++];
  if (first < 0x80) return { length: first, offset };
  const count = first & 0x7f;
  if (count === 0 || count > 4) throw new Error("Unsupported DER length.");
  if (offset + count > buf.length) throw new Error("Truncated DER.");
  let length = 0;
  for (let i = 0; i < count; i++) length = (length << 8) | buf[offset++];
  if (length < 0x80) throw new Error("DER length is not shortest-form.");
  return { length, offset };
}

function parseOne(buf: Uint8Array, offset: number, end: number): { node: Asn; offset: number } {
  if (offset >= end) throw new Error("Truncated DER.");
  const ident = buf[offset++];
  const cls = ident >> 6;
  const constructed = (ident & 0x20) !== 0;
  const tag = ident & 0x1f;
  if (tag === 0x1f) throw new Error("High-tag-number DER is not used for these keys.");
  const len = readLength(buf, offset);
  offset = len.offset;
  if (offset + len.length > end) throw new Error("DER value runs past its parent.");
  const value = buf.slice(offset, offset + len.length);
  offset += len.length;
  const children: Asn[] = [];
  if (constructed) {
    let c = 0;
    while (c < value.length) {
      const next = parseOne(value, c, value.length);
      children.push(next.node);
      c = next.offset;
    }
    if (c !== value.length) throw new Error("DER sequence has trailing bytes.");
  }
  return { node: { cls, constructed, tag, value, children }, offset };
}

export function parseDer(buf: Uint8Array): Asn {
  const { node, offset } = parseOne(buf, 0, buf.length);
  if (offset !== buf.length) throw new Error("DER has trailing bytes.");
  return node;
}

export function expectTag(node: Asn, cls: number, tag: number): Asn {
  if (node.cls !== cls || node.tag !== tag) {
    throw new Error(`Unexpected ASN.1 tag (class ${node.cls} number ${node.tag}).`);
  }
  return node;
}

export function intOf(node: Asn): bigint {
  expectTag(node, 0, 2);
  if (node.value.length === 0) throw new Error("Empty INTEGER.");
  if (node.value[0] & 0x80) throw new Error("Negative INTEGER.");
  if (node.value.length > 1 && node.value[0] === 0 && (node.value[1] & 0x80) === 0) {
    throw new Error("INTEGER is not shortest-form.");
  }
  let n = 0n;
  for (const b of node.value) n = (n << 8n) | BigInt(b);
  return n;
}

export function oidOf(node: Asn): string {
  expectTag(node, 0, 6);
  const b = node.value;
  if (b.length === 0) throw new Error("Empty OID.");
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let val = 0;
  let saw = false;
  for (let i = 1; i < b.length; i++) {
    saw = true;
    val = (val << 7) | (b[i] & 0x7f);
    if ((b[i] & 0x80) === 0) {
      parts.push(val);
      val = 0;
      saw = false;
    }
  }
  if (saw) throw new Error("Truncated OID.");
  return parts.join(".");
}

export function bitPayload(node: Asn): Uint8Array {
  expectTag(node, 0, 3);
  if (node.value.length < 1) throw new Error("Empty BIT STRING.");
  if (node.value[0] !== 0) throw new Error("BIT STRING unused-bits count is not zero.");
  return node.value.slice(1);
}

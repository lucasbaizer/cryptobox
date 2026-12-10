import type { Analysis } from "./analyze";
import type { GenRequest, KeyMaterial, RawSpec } from "./keys";
import type { Exchange } from "./exchange";
import type { HashAlg, NonceMode, SignatureResult, Verification } from "./verify";

type WorkerRequest =
  | { id: number; op: "generate"; req: GenRequest }
  | { id: number; op: "parse"; text: string }
  | { id: number; op: "parseRaw"; text: string; spec: RawSpec }
  | { id: number; op: "analyze"; text: string }
  | { id: number; op: "verify"; keyText: string; signatureText: string; message: Uint8Array; hash: HashAlg }
  | { id: number; op: "sign"; keyText: string; message: Uint8Array; hash: HashAlg; nonce: NonceMode }
  | { id: number; op: "verifyMlDsa"; keyText: string; signatureText: string; message: Uint8Array }
  | { id: number; op: "signMlDsa"; keyText: string; message: Uint8Array }
  | { id: number; op: "ecdh"; privateText: string; peerText: string };

type Response = {
  id: number;
  key?: KeyMaterial;
  analysis?: Analysis;
  verification?: Verification;
  signature?: SignatureResult;
  exchange?: Exchange;
  error?: string;
};

let worker: Worker | null = null;
let nextId = 0;
const pending = new Map<number, { resolve: (response: Response) => void; reject: (err: Error) => void }>();

function client(): Worker {
  if (worker) return worker;
  worker = new Worker(new URL("./key.worker.ts", import.meta.url), { type: "module" });
  worker.onmessage = (event: MessageEvent<Response>) => {
    const waiting = pending.get(event.data.id);
    if (!waiting) return;
    pending.delete(event.data.id);
    if (event.data.error) waiting.reject(new Error(event.data.error));
    else waiting.resolve(event.data);
  };
  worker.onerror = (event) => {
    const message = event.message || "The key worker failed.";
    for (const waiting of pending.values()) waiting.reject(new Error(message));
    pending.clear();
    worker = null;
  };
  return worker;
}

function call(request: WorkerRequest): Promise<Response> {
  return new Promise((resolve, reject) => {
    pending.set(request.id, { resolve, reject });
    client().postMessage(request);
  });
}

async function callKey(request: WorkerRequest): Promise<KeyMaterial> {
  const response = await call(request);
  if (!response.key) throw new Error("Key operation failed.");
  return response.key;
}

export function generateKeyOffThread(req: GenRequest): Promise<KeyMaterial> {
  return callKey({ id: ++nextId, op: "generate", req });
}

export function parseKeyOffThread(text: string): Promise<KeyMaterial> {
  return callKey({ id: ++nextId, op: "parse", text });
}

export function parseRawKeyOffThread(text: string, spec: RawSpec): Promise<KeyMaterial> {
  return callKey({ id: ++nextId, op: "parseRaw", text, spec });
}

export async function analyzeOffThread(text: string): Promise<Analysis> {
  const response = await call({ id: ++nextId, op: "analyze", text });
  if (!response.analysis) throw new Error("Key operation failed.");
  return response.analysis;
}

export async function verifyOffThread(
  keyText: string,
  signatureText: string,
  message: Uint8Array,
  hash: HashAlg,
): Promise<Verification> {
  const response = await call({ id: ++nextId, op: "verify", keyText, signatureText, message, hash });
  if (!response.verification) throw new Error("Key operation failed.");
  return response.verification;
}

export async function signOffThread(
  keyText: string,
  message: Uint8Array,
  hash: HashAlg,
  nonce: NonceMode,
): Promise<SignatureResult> {
  const response = await call({ id: ++nextId, op: "sign", keyText, message, hash, nonce });
  if (!response.signature) throw new Error("Key operation failed.");
  return response.signature;
}

export async function verifyMlDsaOffThread(
  keyText: string,
  signatureText: string,
  message: Uint8Array,
): Promise<Verification> {
  const response = await call({ id: ++nextId, op: "verifyMlDsa", keyText, signatureText, message });
  if (!response.verification) throw new Error("Key operation failed.");
  return response.verification;
}

export async function signMlDsaOffThread(keyText: string, message: Uint8Array): Promise<SignatureResult> {
  const response = await call({ id: ++nextId, op: "signMlDsa", keyText, message });
  if (!response.signature) throw new Error("Key operation failed.");
  return response.signature;
}

export async function ecdhOffThread(privateText: string, peerText: string): Promise<Exchange> {
  const response = await call({ id: ++nextId, op: "ecdh", privateText, peerText });
  if (!response.exchange) throw new Error("Key operation failed.");
  return response.exchange;
}

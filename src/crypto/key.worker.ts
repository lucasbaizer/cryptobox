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

const scope = globalThis as unknown as {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null;
  postMessage: (message: Response) => void;
};

scope.onmessage = (event) => {
  const message = event.data;
  void run(message).then(
    (result) => scope.postMessage({ id: message.id, ...result }),
    (err: unknown) =>
      scope.postMessage({
        id: message.id,
        error: err instanceof Error ? err.message : "Key operation failed.",
      }),
  );
};

async function run(message: WorkerRequest): Promise<{ key?: KeyMaterial; analysis?: Analysis; verification?: Verification; signature?: SignatureResult; exchange?: Exchange }> {
  // Load the curve code after the worker is listening. A static import pulls in
  // the wasm module's top-level await, and Vite's dev worker never finishes
  // evaluating that graph, so generation would spin forever.
  const { generateKey, parseKey, parseRawKey } = await import("./keys");
  if (message.op === "generate") return { key: await generateKey(message.req) };
  if (message.op === "parse") return { key: parseKey(message.text) };
  if (message.op === "parseRaw") return { key: parseRawKey(message.text, message.spec) };
  if (message.op === "analyze") {
    const { analyze } = await import("./analyze");
    return { analysis: analyze(message.text) };
  }
  if (message.op === "verify") {
    const { verifyEcdsa } = await import("./verify");
    return {
      verification: await verifyEcdsa(message.keyText, message.signatureText, message.message, message.hash),
    };
  }
  if (message.op === "sign") {
    const { signEcdsa } = await import("./verify");
    return {
      signature: await signEcdsa(message.keyText, message.message, message.hash, message.nonce),
    };
  }
  if (message.op === "verifyMlDsa") {
    const { verifyMlDsa } = await import("./verify");
    return {
      verification: verifyMlDsa(message.keyText, message.signatureText, message.message),
    };
  }
  if (message.op === "signMlDsa") {
    const { signMlDsa } = await import("./verify");
    return { signature: signMlDsa(message.keyText, message.message) };
  }
  const { deriveSharedSecret } = await import("./exchange");
  return { exchange: deriveSharedSecret(message.privateText, message.peerText) };
}

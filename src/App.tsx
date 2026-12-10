import { useEffect, useMemo, useState } from "react";
import {
  curveNames,
  describeKey,
  encodeKey,
  FORMATS,
  formatsFor,
  type FormatInfo,
  type GenRequest,
  type KeyMaterial,
  type MlDsaParam,
  type MlKemParam,
  type OkpAlg,
  type RawSpec,
} from "./crypto/keys";
import type { Analysis, AnalysisField } from "./crypto/analyze";
import { bytesToHex, hexToBytes } from "./crypto/bytes";
import { HASHES, type HashAlg } from "./crypto/verify";
import { analyzeOffThread, ecdhOffThread, generateKeyOffThread, parseKeyOffThread, parseRawKeyOffThread, signMlDsaOffThread, signOffThread, verifyMlDsaOffThread, verifyOffThread } from "./crypto/worker-client";

type Tab = "generate" | "convert" | "analyze" | "verify" | "exchange";
type Family = GenRequest["family"];
type EcdsaMode = "sign" | "verify";
type SigAlg = "ecdsa" | "mldsa";
type Report = { summary: string; fields: AnalysisField[]; valid?: boolean };

const CURVES = curveNames();
const OKP_ALGS: OkpAlg[] = ["Ed25519", "X25519", "Ed448", "X448"];
const DSA_PARAMS: MlDsaParam[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const KEM_PARAMS: MlKemParam[] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

export default function App() {
  const [tab, setTab] = useState<Tab>("generate");
  const [family, setFamily] = useState<Family>("ec");
  const [bits, setBits] = useState<2048 | 3072 | 4096>(2048);
  const [exponent, setExponent] = useState<3 | 65537>(65537);
  const [curve, setCurve] = useState("secp256r1");
  const [okp, setOkp] = useState<OkpAlg>("Ed25519");
  const [dsa, setDsa] = useState<MlDsaParam>("ML-DSA-65");
  const [kem, setKem] = useState<MlKemParam>("ML-KEM-768");
  const [privateFormat, setPrivateFormat] = useState("pkcs8-pem");
  const [publicFormat, setPublicFormat] = useState("spki-pem");
  const [targetFormat, setTargetFormat] = useState("spki-pem");
  const [convertKey, setConvertKey] = useState<KeyMaterial | null>(null);
  const [input, setInput] = useState("");
  const [raw, setRaw] = useState(false);
  const [rawRole, setRawRole] = useState<RawSpec["role"] | "seed" | "expanded">("private");
  const [key, setKey] = useState<KeyMaterial | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"generate" | "read" | "analyze" | "verify" | "sign" | "exchange" | null>(null);
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [ecdsaMode, setEcdsaMode] = useState<EcdsaMode>("verify");
  const [sigAlg, setSigAlg] = useState<SigAlg>("ecdsa");
  const [rfc6979, setRfc6979] = useState(false);
  const [verifyKey, setVerifyKey] = useState("");
  const [verifySig, setVerifySig] = useState("");
  const [verifyMessage, setVerifyMessage] = useState("");
  const [verifyMessageKind, setVerifyMessageKind] = useState<"text" | "hex">("text");
  const [verifyFile, setVerifyFile] = useState<{ name: string; bytes: Uint8Array } | null>(null);
  const [verifyHash, setVerifyHash] = useState<HashAlg>("SHA-256");
  const [report, setReport] = useState<Report | null>(null);
  const [exchangePrivate, setExchangePrivate] = useState("");
  const [exchangePeer, setExchangePeer] = useState("");
  const [exchange, setExchange] = useState<Report | null>(null);
  const [copied, setCopied] = useState("");
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    document.documentElement.dataset.theme === "dark" ? "dark" : "light",
  );

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  const privateFormats = key ? formatsFor(key, "private") : formatsFor(placeholderKey(family, curve, okp, dsa, kem), "private");
  const publicFormats = key ? formatsFor(key, "public") : formatsFor(placeholderKey(family, curve, okp, dsa, kem), "public");
  const targetFormats = raw
    ? (input.trim() ? allFormats(rawProbe(family, curve, okp, dsa, kem, rawRole)) : [])
    : (convertKey ? allFormats(convertKey) : []);

  useEffect(() => {
    if (tab !== "convert" || raw) {
      setConvertKey(null);
      return;
    }
    const text = input.trim();
    if (!text) {
      setConvertKey(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void parseKeyOffThread(text).then(
        (next) => { if (!cancelled) setConvertKey(next); },
        () => { if (!cancelled) setConvertKey(null); },
      );
    }, 200);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [tab, raw, input]);

  const outputs = useMemo(() => {
    if (!key) return [];
    if (tab === "generate") {
      return [
        field("Private", privateFormat, key),
        field("Public", publicFormat, key),
      ].filter((item): item is Output => item !== null);
    }
    const deriving = !key.publicOnly && targetIsPublic(targetFormat);
    const item = field(deriving ? "Public" : "Converted", targetFormat, key);
    return item ? [item] : [];
  }, [key, tab, privateFormat, publicFormat, targetFormat]);

  function messageBytes(): Uint8Array {
    if (verifyFile) return verifyFile.bytes;
    if (verifyMessageKind === "hex") return verifyMessage.trim() ? hexToBytes(verifyMessage) : new Uint8Array();
    return new TextEncoder().encode(verifyMessage);
  }

  async function onVerify() {
    if (busy) return;
    setBusy("verify");
    setError("");
    try {
      const message = messageBytes();
      setReport(sigAlg === "mldsa"
        ? await verifyMlDsaOffThread(verifyKey, verifySig, message)
        : await verifyOffThread(verifyKey, verifySig, message, verifyHash));
    } catch (err) {
      setReport(null);
      setError(err instanceof Error ? err.message : "Could not verify that signature.");
    } finally {
      setBusy(null);
    }
  }

  async function onSign() {
    if (busy) return;
    setBusy("sign");
    setError("");
    try {
      const message = messageBytes();
      const signed = sigAlg === "mldsa"
        ? await signMlDsaOffThread(verifyKey, message)
        : await signOffThread(verifyKey, message, verifyHash, rfc6979 ? "rfc6979" : "random");
      setReport(signed);
      setVerifySig(signed.signatureHex);
    } catch (err) {
      setReport(null);
      setError(err instanceof Error ? err.message : "Could not sign that message.");
    } finally {
      setBusy(null);
    }
  }

  async function onAnalyze(text: string) {
    if (busy) return;
    setBusy("analyze");
    setError("");
    try {
      setAnalysis(await analyzeOffThread(text));
    } catch (err) {
      setAnalysis(null);
      setError(err instanceof Error ? err.message : "Could not analyze that object.");
    } finally {
      setBusy(null);
    }
  }

  async function onUpload(file: File) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const text = bytes[0] === 0x30 ? bytesToHex(bytes) : new TextDecoder().decode(bytes);
    setInput(text);
    await onAnalyze(text);
  }

  async function onGenerate() {
    if (busy) return;
    setBusy("generate");
    setError("");
    try {
      const next = await generateKeyOffThread(request(family, bits, exponent, curve, okp, dsa, kem));
      setKey(next);
      ensureFormats(next, setPrivateFormat, privateFormat, setPublicFormat, publicFormat);
    } catch (err) {
      setKey(null);
      setError(err instanceof Error ? err.message : "Key generation failed.");
    } finally {
      setBusy(null);
    }
  }

  async function onExchange() {
    if (busy) return;
    setBusy("exchange");
    setError("");
    try {
      setExchange(await ecdhOffThread(exchangePrivate, exchangePeer));
    } catch (err) {
      setExchange(null);
      setError(err instanceof Error ? err.message : "Could not compute that shared secret.");
    } finally {
      setBusy(null);
    }
  }

  async function onConvert() {
    if (busy) return;
    setBusy("read");
    setError("");
    try {
      const next = raw
        ? await parseRawKeyOffThread(input, rawSpec(family, curve, okp, dsa, kem, rawRole))
        : await parseKeyOffThread(input);
      setKey(next);
      ensureFormats(next, setPrivateFormat, privateFormat, setPublicFormat, publicFormat);
      const all = [...formatsFor(next, "private"), ...formatsFor(next, "public")];
      if (!all.some((f) => f.id === targetFormat) && all[0]) setTargetFormat(all[0].id);
    } catch (err) {
      setKey(null);
      setError(err instanceof Error ? err.message : "Could not read that key.");
    } finally {
      setBusy(null);
    }
  }

  async function copy(text: string, id: string) {
    await navigator.clipboard.writeText(text);
    setCopied(id);
    window.setTimeout(() => setCopied(""), 1200);
  }

  function download(text: string, filename: string) {
    const blob = new Blob([text.endsWith("\n") ? text : `${text}\n`], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="page">
      <header className="top">
        <div className="top-row">
          <div>
            <p className="mark">Cryptobox</p>
            <h1>Browser-based cryptography utilities</h1>
          </div>
          <button
            type="button"
            className="theme"
            aria-pressed={theme === "dark"}
            onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
          >
            {theme === "dark" ? "Light mode" : "Dark mode"}
          </button>
        </div>
        <p className="lede">
          Cryptography utilities, running locally in your browser. Nothing is saved or uploaded anywhere.
          Blazingly fast cryptography powered by Rust with WebAssembly.
        </p>
      </header>

      <nav className="tabs">
        {(
          [
            ["generate", "Generate"],
            ["convert", "Convert"],
            ["analyze", "Analyze"],
            ["verify", "Signatures"],
            ["exchange", "Exchange"],
          ] as const
        ).map(([id, label]) => (
          <button key={id} className={tab === id ? "tab on" : "tab"} onClick={() => { setTab(id); setError(""); }}>
            {label}
          </button>
        ))}
      </nav>

      <div className="layout">
        <section className="panel">
          {tab === "verify" ? (
            <>
              <div className="families">
                {(["ecdsa", "mldsa"] as const).map((alg) => (
                  <button
                    key={alg}
                    type="button"
                    className={sigAlg === alg ? "chip on" : "chip"}
                    onClick={() => { setSigAlg(alg); setReport(null); setError(""); }}
                  >
                    {alg === "ecdsa" ? "ECDSA" : "ML-DSA"}
                  </button>
                ))}
              </div>
              <div className="families">
                {(["sign", "verify"] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    className={ecdsaMode === mode ? "chip on" : "chip"}
                    onClick={() => { setEcdsaMode(mode); setReport(null); setError(""); }}
                  >
                    {mode === "sign" ? "Sign" : "Verify"}
                  </button>
                ))}
              </div>
              <label className="stack">{ecdsaMode === "sign" ? "Private key" : "Public key"}
                <textarea
                  className="compact"
                  value={verifyKey}
                  spellCheck={false}
                  onChange={(e) => setVerifyKey(e.target.value)}
                  placeholder={
                    sigAlg === "mldsa"
                      ? (ecdsaMode === "sign" ? "ML-DSA private key: PEM, DER, or JWK" : "ML-DSA public or private key: PEM, DER, or JWK")
                      : (ecdsaMode === "sign" ? "EC private key: PEM, DER, JWK, or OpenSSH" : "EC public or private key: PEM, DER, JWK, or OpenSSH")
                  }
                />
              </label>
              {ecdsaMode === "verify" && (
                <label>Signature
                  <textarea
                    className="compact"
                    value={verifySig}
                    spellCheck={false}
                    onChange={(e) => setVerifySig(e.target.value)}
                    placeholder={sigAlg === "mldsa" ? "Raw signature, as hex or Base64" : "DER or raw r||s, as hex or Base64"}
                  />
                </label>
              )}
              <label>Message
                <textarea
                  className="compact"
                  value={verifyMessage}
                  spellCheck={false}
                  readOnly={verifyFile !== null}
                  onChange={(e) => {
                    setVerifyFile(null);
                    setVerifyMessage(e.target.value);
                  }}
                  placeholder={verifyMessageKind === "hex"
                    ? (ecdsaMode === "sign" ? "Hex bytes to sign" : "Hex bytes that were signed")
                    : (ecdsaMode === "sign" ? "Text to sign" : "Text that was signed")}
                />
              </label>
              <div className="row">
                {sigAlg === "ecdsa" && (
                  <label>Hash
                    <select value={verifyHash} onChange={(e) => setVerifyHash(e.target.value as HashAlg)}>
                      {HASHES.map((name) => <option key={name} value={name}>{name}</option>)}
                    </select>
                  </label>
                )}
                <label>Message is
                  <select
                    value={verifyMessageKind}
                    disabled={verifyFile !== null}
                    onChange={(e) => setVerifyMessageKind(e.target.value as "text" | "hex")}
                  >
                    <option value="text">text (UTF-8)</option>
                    <option value="hex">hex</option>
                  </select>
                </label>
              </div>
              {sigAlg === "ecdsa" && ecdsaMode === "sign" && (
                <label className="check">
                  <input type="checkbox" checked={rfc6979} onChange={(e) => setRfc6979(e.target.checked)} />
                  RFC 6979 deterministic nonce
                </label>
              )}
              <div className="row">
                <button
                  className="go"
                  disabled={busy !== null}
                  aria-busy={busy === "sign" || busy === "verify"}
                  onClick={() => void (ecdsaMode === "sign" ? onSign() : onVerify())}
                >
                  {ecdsaMode === "sign"
                    ? (busy === "sign" ? <><Spinner /> Signing…</> : "Sign")
                    : (busy === "verify" ? <><Spinner /> Verifying…</> : "Verify")}
                </button>
                <label className="file">Upload message
                  <input
                    type="file"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      e.target.value = "";
                      if (!file) return;
                      void file.arrayBuffer().then((buf) => {
                        setVerifyFile({ name: file.name, bytes: new Uint8Array(buf) });
                      });
                    }}
                  />
                </label>
              </div>
              {verifyFile && (
                <p className="hint">
                  Using {verifyFile.name} ({verifyFile.bytes.length} bytes).{" "}
                  <button type="button" className="inline" onClick={() => setVerifyFile(null)}>Use the text box</button>
                </p>
              )}
              <p className="hint">
                {sigAlg === "mldsa"
                  ? (ecdsaMode === "sign"
                    ? "ML-DSA signs the message bytes. Each signature includes fresh randomness from crypto.getRandomValues, so the same message signs differently each time. Either signature verifies with the public key. Nothing is uploaded."
                    : "ML-DSA checks a raw signature, as hex or Base64, against the message bytes. A private key is accepted and its public key is used. Nothing is uploaded.")
                  : (ecdsaMode === "sign"
                    ? "ECDSA over a SECG curve. The nonce is random, from crypto.getRandomValues, unless RFC 6979 is selected. RFC 6979 derives it from the private key and the message hash, so the same inputs sign the same way. Cryptobox hashes the message bytes and does not upload anything."
                    : "ECDSA over a SECG curve. The signature is a DER sequence of r and s, or raw r||s. Cryptobox hashes the message bytes. It does not decrypt or upload anything.")}
              </p>
            </>
          ) : tab === "exchange" ? (
            <>
              <label className="stack">Private key
                <textarea
                  className="compact"
                  value={exchangePrivate}
                  spellCheck={false}
                  onChange={(e) => setExchangePrivate(e.target.value)}
                  placeholder="EC, X25519, or X448 private key: PEM, DER, JWK, or OpenSSH"
                />
              </label>
              <label>Peer public key
                <textarea
                  className="compact"
                  value={exchangePeer}
                  spellCheck={false}
                  onChange={(e) => setExchangePeer(e.target.value)}
                  placeholder="Peer public key on the same curve or algorithm"
                />
              </label>
              <button className="go" disabled={busy !== null} aria-busy={busy === "exchange"} onClick={() => void onExchange()}>
                {busy === "exchange" ? <><Spinner /> Computing…</> : "Compute shared secret"}
              </button>
              <p className="hint">
                ECDH over every SECG curve, plus X25519 and X448. The shared secret is the raw x coordinate, or the X25519 or X448 output.
                A private key in the peer box uses that key's public key. Nothing is uploaded.
              </p>
            </>
          ) : tab === "analyze" ? (
            <>
              <label className="stack">Object
                <textarea
                  value={input}
                  spellCheck={false}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="PEM, DER hex, DER Base64, JWK, or OpenSSH"
                />
              </label>
              <div className="row">
                <button className="go" disabled={busy !== null} aria-busy={busy === "analyze"} onClick={() => void onAnalyze(input)}>
                  {busy === "analyze" ? <><Spinner /> Analyzing…</> : "Analyze"}
                </button>
                <label className="file">Upload
                  <input
                    type="file"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      e.target.value = "";
                      if (file) void onUpload(file);
                    }}
                  />
                </label>
              </div>
              <p className="hint">
                Paste or upload a key. Cryptobox names the encoding and format, then shows the fields inside.
                Encrypted PEM is identified and left encrypted.
              </p>
            </>
          ) : tab === "generate" ? (
            <>
              <FamilyPicker family={family} onChange={setFamily} />
              {family === "rsa" && (
                <div className="row">
                  <label>Modulus
                    <select value={bits} onChange={(e) => setBits(Number(e.target.value) as 2048 | 3072 | 4096)}>
                      <option value={2048}>2048</option>
                      <option value={3072}>3072</option>
                      <option value={4096}>4096</option>
                    </select>
                  </label>
                  <label>Public exponent
                    <select value={exponent} onChange={(e) => setExponent(Number(e.target.value) as 3 | 65537)}>
                      <option value={65537}>65537</option>
                      <option value={3}>3</option>
                    </select>
                  </label>
                </div>
              )}
              {family === "ec" && <CurveSelect curve={curve} onChange={setCurve} />}
              {family === "okp" && <AlgSelect label="Algorithm" value={okp} options={OKP_ALGS} onChange={(v) => setOkp(v as OkpAlg)} />}
              {family === "mldsa" && <AlgSelect label="Parameter set" value={dsa} options={DSA_PARAMS} onChange={(v) => setDsa(v as MlDsaParam)} />}
              {family === "mlkem" && <AlgSelect label="Parameter set" value={kem} options={KEM_PARAMS} onChange={(v) => setKem(v as MlKemParam)} />}
              <FormatSelect label="Private encoding" value={privateFormat} options={privateFormats} onChange={setPrivateFormat} />
              <FormatSelect label="Public encoding" value={publicFormat} options={publicFormats} onChange={setPublicFormat} />
              <button className="go" disabled={busy !== null} aria-busy={busy === "generate"} onClick={() => void onGenerate()}>
                {busy === "generate" ? <><Spinner /> Generating…</> : "Generate key"}
              </button>
              {family === "ec" && curve.startsWith("sect") && (
                <p className="hint">Binary-field curves run in a background worker. sect571 can still take a few seconds, and the rest of the page stays usable.</p>
              )}
            </>
          ) : (
            <>
              <label className="stack">Key
                <textarea
                  value={input}
                  spellCheck={false}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="PEM, DER hex, DER Base64, JWK, or OpenSSH"
                />
              </label>
              <label className="check">
                <input type="checkbox" checked={raw} onChange={(e) => setRaw(e.target.checked)} />
                Raw bytes (hex, Base64, or Base64url). Choose the algorithm below.
              </label>
              {raw && (
                <>
                  <FamilyPicker family={family} onChange={setFamily} allowRsa={false} />
                  {family === "ec" && <CurveSelect curve={curve} onChange={setCurve} />}
                  {family === "okp" && <AlgSelect label="Algorithm" value={okp} options={OKP_ALGS} onChange={(v) => setOkp(v as OkpAlg)} />}
                  {family === "mldsa" && <AlgSelect label="Parameter set" value={dsa} options={DSA_PARAMS} onChange={(v) => setDsa(v as MlDsaParam)} />}
                  {family === "mlkem" && <AlgSelect label="Parameter set" value={kem} options={KEM_PARAMS} onChange={(v) => setKem(v as MlKemParam)} />}
                  <label>These bytes are
                    <select value={rawRole} onChange={(e) => setRawRole(e.target.value as typeof rawRole)}>
                      <option value="private">a private scalar or seed</option>
                      {(family === "mldsa" || family === "mlkem") && <option value="expanded">an expanded private key</option>}
                      {(family === "mldsa" || family === "mlkem") && <option value="seed">a seed</option>}
                      <option value="public">a public key</option>
                    </select>
                  </label>
                </>
              )}
              <FormatSelect
                label="Target encoding"
                value={targetFormat}
                options={targetFormats}
                onChange={setTargetFormat}
              />
              <button className="go" disabled={busy !== null} aria-busy={busy === "read"} onClick={() => void onConvert()}>
                {busy === "read" ? <><Spinner /> Working…</> : "Convert"}
              </button>
              <p className="hint">
                Paste a private or public key. The target list stays empty until that key is recognized, then it lists encodings for that key. A public target, such as SPKI, derives the public key. Raw bytes use the algorithm chosen above.
                PKCS#8 is the usual private encoding. RSA also converts to PKCS#1. Named elliptic curves convert to SEC1.
                ML-DSA and ML-KEM follow the seed, expanded, and both private-key CHOICE in RFC 9881 and RFC 9935.
                Ed25519, RSA, and NIST P-256, P-384, and P-521 also convert to OpenSSH.
                Encrypted PEM and encrypted OpenSSH keys are rejected.
              </p>
            </>
          )}
          {error && <p className="error" role="alert">{error}</p>}
        </section>

        <section className="panel out">
          {busy && (
            <p className="status" role="status">
              <Spinner /> {busy === "generate" ? "Generating key…" : busy === "analyze" ? "Analyzing…" : busy === "sign" ? "Signing signature…" : busy === "verify" ? "Verifying signature…" : busy === "exchange" ? "Computing shared secret…" : "Reading key…"}
            </p>
          )}
          {tab === "analyze" ? (
            <AnalysisView analysis={analysis} copied={copied} onCopy={copy} />
          ) : tab === "verify" ? (
            <ReportView
              report={report}
              copied={copied}
              onCopy={copy}
              empty={ecdsaMode === "sign" ? "The signature appears here." : "The verdict appears here."}
              tone={report && "valid" in report ? (report.valid ? "ok" : "bad") : undefined}
            />
          ) : tab === "exchange" ? (
            <ReportView report={exchange} copied={copied} onCopy={copy} empty="The shared secret appears here." />
          ) : key ? (
            <p className="summary">{tab === "convert" && !key.publicOnly && targetIsPublic(targetFormat) ? `Public key from ${describeKey(key)}` : describeKey(key)}</p>
          ) : (
            <p className="summary muted">Output appears here.</p>
          )}
          {(tab === "generate" || tab === "convert") && outputs.map((item) => (
            <article key={item.title + item.format} className="block">
              <header>
                <h2>{item.title}</h2>
                <span>{item.label}</span>
                <button onClick={() => void copy(item.text, item.format)}>
                  {copied === item.format ? "Copied" : "Copy"}
                </button>
                <button onClick={() => download(item.text, fileName(key, item.format))}>Download</button>
              </header>
              <pre>{item.text}</pre>
            </article>
          ))}
          {(tab === "generate" || tab === "convert") && key && outputs.length === 0 && <p className="hint">This encoding does not apply to the current key. Choose another format.</p>}
        </section>
      </div>
    </div>
  );
}

function ReportView({
  report,
  copied,
  onCopy,
  empty,
  tone,
}: {
  report: { summary: string; fields: { label: string; value: string; mono?: boolean }[] } | null;
  copied: string;
  onCopy: (text: string, id: string) => Promise<void>;
  empty: string;
  tone?: "ok" | "bad";
}) {
  if (!report) return <p className="summary muted">{empty}</p>;
  return (
    <>
      <p className={tone ? `summary ${tone}` : "summary"}>{report.summary}</p>
      {report.fields.map((field) => (
        <article key={field.label} className="block">
          <header>
            <h2>{field.label}</h2>
            {field.mono && <button onClick={() => void onCopy(field.value, field.label)}>
              {copied === field.label ? "Copied" : "Copy"}
            </button>}
          </header>
          {field.mono ? <pre>{field.value}</pre> : <p className="fact">{field.value}</p>}
        </article>
      ))}
    </>
  );
}

function AnalysisView({ analysis, copied, onCopy }: { analysis: Analysis | null; copied: string; onCopy: (text: string, id: string) => Promise<void> }) {
  if (!analysis) return <p className="summary muted">The reading appears here.</p>;
  return (
    <>
      <p className="summary">{analysis.summary}</p>
      {analysis.fields.map((field) => {
        const justCopied = copied === field.label;
        return (
          <article key={field.label} className="block">
            <header>
              <h2>{field.label}</h2>
              {field.mono && justCopied && <span>Copied</span>}
            </header>
            {field.mono ? (
              <button
                type="button"
                className={justCopied ? "inkwell copied" : "inkwell"}
                onClick={() => void onCopy(field.value, field.label)}
              >
                <span className="sr">{justCopied ? "Copied." : `Copy ${field.label}.`}</span>
                {field.value}
              </button>
            ) : (
              <p className="fact">{field.value}</p>
            )}
          </article>
        );
      })}
    </>
  );
}

function Spinner() {
  return <span className="spinner" aria-hidden="true" />;
}

function FamilyPicker({ family, onChange, allowRsa = true }: { family: Family; onChange: (f: Family) => void; allowRsa?: boolean }) {
  const items: [Family, string][] = [
    ["rsa", "RSA"],
    ["ec", "SECG curve"],
    ["okp", "Ed / X"],
    ["mldsa", "ML-DSA"],
    ["mlkem", "ML-KEM"],
  ];
  return (
    <div className="families">
      {items.filter(([id]) => allowRsa || id !== "rsa").map(([id, label]) => (
        <button key={id} className={family === id ? "chip on" : "chip"} onClick={() => onChange(id)} type="button">{label}</button>
      ))}
    </div>
  );
}

function CurveSelect({ curve, onChange }: { curve: string; onChange: (c: string) => void }) {
  return (
    <label>Curve
      <select value={curve} onChange={(e) => onChange(e.target.value)}>
        <optgroup label="Prime field">
          {CURVES.filter((c) => c.kind === "prime").map((c) => (
            <option key={c.name} value={c.name}>{c.name} · {c.degree}-bit</option>
          ))}
        </optgroup>
        <optgroup label="Binary field">
          {CURVES.filter((c) => c.kind === "binary").map((c) => (
            <option key={c.name} value={c.name}>{c.name} · {c.degree}-bit</option>
          ))}
        </optgroup>
      </select>
    </label>
  );
}

function AlgSelect({ label, value, options, onChange }: { label: string; value: string; options: string[]; onChange: (v: string) => void }) {
  return (
    <label>{label}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    </label>
  );
}

function FormatSelect({ label, value, options, onChange }: { label: string; value: string; options: FormatInfo[]; onChange: (v: string) => void }) {
  const current = options.some((f) => f.id === value) ? value : (options[0]?.id ?? "");
  return (
    <label>{label}
      <select value={options.length === 0 ? "" : current} disabled={options.length === 0} onChange={(e) => onChange(e.target.value)}>
        {options.length === 0 && <option value=""></option>}
        {options.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}
      </select>
    </label>
  );
}

function targetIsPublic(format: string): boolean {
  return FORMATS.find((item) => item.id === format)?.side === "public";
}

type Output = { title: string; format: string; label: string; text: string };

function field(title: string, format: string, key: KeyMaterial): Output | null {
  try {
    const text = encodeKey(key, format);
    const label = [...formatsFor(key, "private"), ...formatsFor(key, "public")].find((f) => f.id === format)?.label ?? format;
    return { title, format, label, text };
  } catch {
    return null;
  }
}

function request(family: Family, bits: 2048 | 3072 | 4096, exponent: 3 | 65537, curve: string, okp: OkpAlg, dsa: MlDsaParam, kem: MlKemParam): GenRequest {
  if (family === "rsa") return { family, bits, exponent };
  if (family === "ec") return { family, curve };
  if (family === "okp") return { family, alg: okp };
  if (family === "mldsa") return { family, param: dsa };
  return { family: "mlkem", param: kem };
}

function rawSpec(family: Family, curve: string, okp: OkpAlg, dsa: MlDsaParam, kem: MlKemParam, role: string): RawSpec {
  if (family === "ec") return { family, curve, role: role === "public" ? "public" : "private" };
  if (family === "okp") return { family, alg: okp, role: role === "public" ? "public" : "private" };
  if (family === "mldsa") {
    const picked = role === "public" || role === "expanded" || role === "seed" ? role : "seed";
    return { family, param: dsa, role: picked };
  }
  const picked = role === "public" || role === "expanded" || role === "seed" ? role : "seed";
  return { family: "mlkem", param: kem, role: picked };
}

function allFormats(material: KeyMaterial): FormatInfo[] {
  return [...formatsFor(material, "private"), ...formatsFor(material, "public")];
}

function rawProbe(family: Family, curve: string, okp: OkpAlg, dsa: MlDsaParam, kem: MlKemParam, role: string): KeyMaterial {
  const spec = rawSpec(family, curve, okp, dsa, kem, role);
  if (spec.family === "ec") {
    return spec.role === "public"
      ? { kind: "ec", publicOnly: true, curve: spec.curve, publicKey: new Uint8Array() }
      : { kind: "ec", publicOnly: false, curve: spec.curve, d: 1n, publicKey: new Uint8Array() };
  }
  if (spec.family === "okp") {
    return spec.role === "public"
      ? { kind: "okp", publicOnly: true, alg: spec.alg, publicKey: new Uint8Array() }
      : { kind: "okp", publicOnly: false, alg: spec.alg, seed: new Uint8Array(1), publicKey: new Uint8Array() };
  }
  if (spec.role === "public") return { kind: spec.family, publicOnly: true, param: spec.param, publicKey: new Uint8Array() };
  if (spec.role === "expanded") return { kind: spec.family, publicOnly: false, param: spec.param, expanded: new Uint8Array(1), publicKey: new Uint8Array() };
  return { kind: spec.family, publicOnly: false, param: spec.param, seed: new Uint8Array(1), expanded: new Uint8Array(1), publicKey: new Uint8Array() };
}

function placeholderKey(family: Family, curve: string, okp: OkpAlg, dsa: MlDsaParam, kem: MlKemParam): KeyMaterial {
  if (family === "rsa") return { kind: "rsa", publicOnly: false, n: 1n, e: 65537n, d: 1n, p: 1n, q: 1n, dp: 1n, dq: 1n, qi: 1n };
  if (family === "ec") return { kind: "ec", publicOnly: false, curve, d: 1n, publicKey: new Uint8Array() };
  if (family === "okp") return { kind: "okp", publicOnly: false, alg: okp, seed: new Uint8Array(), publicKey: new Uint8Array() };
  if (family === "mldsa") return { kind: "mldsa", publicOnly: false, param: dsa, seed: new Uint8Array(32), expanded: new Uint8Array(1), publicKey: new Uint8Array() };
  return { kind: "mlkem", publicOnly: false, param: kem, seed: new Uint8Array(64), expanded: new Uint8Array(1), publicKey: new Uint8Array() };
}

function ensureFormats(
  key: KeyMaterial,
  setPriv: (v: string) => void,
  priv: string,
  setPub: (v: string) => void,
  pub: string,
) {
  const privs = formatsFor(key, "private");
  const pubs = formatsFor(key, "public");
  if (!privs.some((f) => f.id === priv) && privs[0]) setPriv(privs[0].id);
  if (!pubs.some((f) => f.id === pub) && pubs[0]) setPub(pubs[0].id);
}

function fileName(key: KeyMaterial | null, format: string): string {
  const stem = key ? describeKey(key).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") : "key";
  const ext = format.includes("pem") && !format.endsWith("b64") ? "pem" : format.includes("jwk") ? "json" : "txt";
  return `${stem}-${format}.${ext}`;
}

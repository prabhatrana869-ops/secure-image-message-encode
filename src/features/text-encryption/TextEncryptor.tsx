import { useMemo, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { decryptText, encryptText, generatePassword, MAX_ENCRYPTED_JSON_BYTES, MAX_PLAINTEXT_BYTES, MIN_PASSWORD_BYTES, parseEncryptedText } from "./crypto";
import type { EncryptedText } from "./crypto";
import { ToolLayout } from "../../components/ToolLayout";

type Mode = "encrypt" | "decrypt";
type Notice = { kind: "error" | "success" | "info"; text: string } | null;

function saveFile(filename: string, content: BlobPart, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Notice({ notice }: { notice: Notice }) {
  return notice ? <p className={`notice notice-${notice.kind}`} role={notice.kind === "error" ? "alert" : "status"} aria-live="polite">{notice.text}</p> : null;
}

function passwordScore(password: string): number {
  if (!password) return 0;
  if (password.length >= 32) return 4;
  let score = 0;
  if (password.length >= 12) score++;
  if (password.length >= 20) score++;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score++;
  if (/\d/.test(password) && /[^A-Za-z0-9]/.test(password)) score++;
  return Math.min(score, 4);
}

export default function TextEncryptor() {
  const [mode, setMode] = useState<Mode>("encrypt");
  const [plaintext, setPlaintext] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [encrypted, setEncrypted] = useState<EncryptedText | null>(null);
  const [encryptedJson, setEncryptedJson] = useState("");
  const [decrypted, setDecrypted] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice>(null);
  const [busy, setBusy] = useState(false);
  const jsonFileInput = useRef<HTMLInputElement>(null);
  const words = useMemo(() => plaintext.trim() ? plaintext.trim().split(/\s+/u).length : 0, [plaintext]);
  const byteLength = useMemo(() => new TextEncoder().encode(plaintext).length, [plaintext]);
  const score = passwordScore(password);

  async function encrypt() {
    setBusy(true);
    setNotice({ kind: "info", text: "Deriving your key and encrypting locally…" });
    setEncrypted(null);
    try {
      const result = await encryptText(plaintext, password);
      setEncrypted(result);
      setNotice({ kind: "success", text: "Encrypted successfully. Your password and original text remain only in this page." });
    } catch (error) {
      setNotice({ kind: "error", text: (error as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function decrypt() {
    setBusy(true);
    setDecrypted(null);
    setNotice({ kind: "info", text: "Authenticating and decrypting locally…" });
    try {
      const result = await decryptText(parseEncryptedText(encryptedJson), password);
      setDecrypted(result);
      setNotice({ kind: "success", text: "Message decrypted successfully." });
    } catch (error) {
      setNotice({ kind: "error", text: (error as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function loadJsonFile(file?: File) {
    if (!file) return;
    try {
      if (file.size > 2_000_000) throw new Error("Encrypted JSON files must be smaller than 2 MB.");
      const text = await file.text();
      parseEncryptedText(text);
      setEncryptedJson(text);
      setDecrypted(null);
      setNotice({ kind: "success", text: "Encrypted file loaded and its format is valid." });
    } catch (error) {
      setNotice({ kind: "error", text: (error as Error).message });
    } finally {
      if (jsonFileInput.current) jsonFileInput.current.value = "";
    }
  }

  function reset() {
    setPlaintext("");
    setPassword("");
    setEncrypted(null);
    setEncryptedJson("");
    setDecrypted(null);
    setNotice(null);
    if (jsonFileInput.current) jsonFileInput.current.value = "";
  }

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setNotice({ kind: "success", text: "Copied to clipboard." });
    } catch {
      setNotice({ kind: "error", text: "Clipboard access is unavailable. Select and copy the text manually." });
    }
  }

  function switchMode(nextMode: Mode) {
    setMode(nextMode);
    setShowPassword(false);
    setNotice(null);
    setDecrypted(null);
  }

  const encryptedText = encrypted ? JSON.stringify(encrypted, null, 2) : "";

  return <ToolLayout eyebrow="TEXT ENCRYPTOR" title="Keep the words yours." description="Encrypt and decrypt private text with authenticated encryption. Keys are derived and used in your browser; nothing is uploaded.">
    <section className="tool-workspace" aria-label="Text encryption tool">
      <div className="tool-tabs" role="tablist" aria-label="Encryption workflow">
        <button type="button" role="tab" aria-selected={mode === "encrypt"} className={mode === "encrypt" ? "selected" : ""} onClick={() => switchMode("encrypt")}>Encrypt text</button>
        <button type="button" role="tab" aria-selected={mode === "decrypt"} className={mode === "decrypt" ? "selected" : ""} onClick={() => switchMode("decrypt")}>Decrypt text</button>
      </div>

      {mode === "encrypt" ? <div className="tool-form">
        <label className="field-title" htmlFor="text-plaintext">Message</label>
        <textarea id="text-plaintext" className="tool-textarea" rows={9} maxLength={MAX_PLAINTEXT_BYTES} value={plaintext} onChange={(event) => { setPlaintext(event.target.value); setEncrypted(null); }} placeholder="Type or paste your private text…" aria-describedby="text-count" />
        <div className="tool-meta" id="text-count"><span>{plaintext.length.toLocaleString()} characters · {words.toLocaleString()} words</span><span>{byteLength.toLocaleString()} / {MAX_PLAINTEXT_BYTES.toLocaleString()} bytes</span></div>

        <label className="field-title" htmlFor="text-password">Password</label>
        <div className="password-control"><input id="text-password" type={showPassword ? "text" : "password"} autoComplete="new-password" value={password} onChange={(event) => { setPassword(event.target.value); setEncrypted(null); }} placeholder="Use a long, unique password" /><button type="button" className="text-control" onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? "Hide password" : "Show password"}>{showPassword ? "Hide" : "Show"}</button></div>
        <div className="password-meta"><div className="strength-track" aria-label={`Password strength: ${score} of 4`}><span data-score={score} /></div><span>{password ? ["Very weak", "Weak", "Fair", "Strong", "Very strong"][score] : "Password strength"}</span><button type="button" className="text-control" onClick={() => { try { const nextPassword = generatePassword(); setPassword(nextPassword); setShowPassword(true); setEncrypted(null); } catch (error) { setNotice({ kind: "error", text: (error as Error).message }); } }}>Generate secure password</button></div>
        <small className="field-hint">Use at least {MIN_PASSWORD_BYTES} UTF-8 bytes; short passwords make encrypted files vulnerable to offline guessing.</small>

        <div className="tool-actions"><button type="button" className="button button-light" onClick={() => void encrypt()} disabled={busy}>{busy ? "Encrypting locally…" : "Encrypt message"}</button><button type="button" className="button button-outline" onClick={() => { setPlaintext(""); setEncrypted(null); setNotice(null); }}>Clear text</button><button type="button" className="button button-quiet" onClick={reset}>Reset</button></div>
        <Notice notice={notice} />

        {encrypted && <div className="tool-result">
          <div className="result-heading"><div><p className="eyebrow">ENCRYPTED OUTPUT</p><h3>Ready to keep or send</h3></div><span className="result-mark">AES-256-GCM</span></div>
          <textarea className="tool-textarea result-json" rows={7} readOnly aria-label="Encrypted JSON output" value={encryptedText} />
          <div className="tool-actions"><button type="button" className="button button-outline" onClick={() => void copy(encryptedText)}>Copy JSON</button><button type="button" className="button button-quiet" onClick={() => saveFile("pixel-secret-encrypted.txt", encryptedText, "text/plain;charset=utf-8")}>Download TXT</button><button type="button" className="button button-quiet" onClick={() => saveFile("pixel-secret-encrypted.json", encryptedText, "application/json")}>Download JSON</button></div>
        </div>}
      </div> : <div className="tool-form">
        <div className="field-row-title"><label className="field-title" htmlFor="encrypted-json">Encrypted JSON</label><button type="button" className="text-control" onClick={() => jsonFileInput.current?.click()}>Upload .json file</button><input ref={jsonFileInput} type="file" accept="application/json,.json" hidden onChange={(event: ChangeEvent<HTMLInputElement>) => void loadJsonFile(event.target.files?.[0])} /></div>
        <textarea id="encrypted-json" className="tool-textarea result-json" rows={9} maxLength={MAX_ENCRYPTED_JSON_BYTES} value={encryptedJson} onChange={(event) => { setEncryptedJson(event.target.value); setDecrypted(null); }} placeholder="Paste the encrypted JSON here…" />
        <label className="field-title" htmlFor="decrypt-password">Original password</label>
        <div className="password-control"><input id="decrypt-password" type={showPassword ? "text" : "password"} autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Enter the password used to encrypt" /><button type="button" className="text-control" onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? "Hide password" : "Show password"}>{showPassword ? "Hide" : "Show"}</button></div>
        <div className="tool-actions"><button type="button" className="button button-light" onClick={() => void decrypt()} disabled={busy}>{busy ? "Decrypting locally…" : "Decrypt message"}</button><button type="button" className="button button-quiet" onClick={reset}>Reset</button></div>
        <Notice notice={notice} />
        {decrypted !== null && <div className="tool-result"><div className="result-heading"><div><p className="eyebrow">RECOVERED TEXT</p><h3>Decrypted in this browser</h3></div></div><textarea className="tool-textarea" rows={7} readOnly aria-label="Recovered plaintext" value={decrypted} /><div className="tool-actions"><button type="button" className="button button-outline" onClick={() => void copy(decrypted)}>Copy text</button><button type="button" className="button button-quiet" onClick={() => saveFile("pixel-secret-decrypted.txt", decrypted, "text/plain;charset=utf-8")}>Download TXT</button></div></div>}
      </div>}
      <p className="privacy-note"><b>Privacy note</b><span>Encrypted output contains the format version, algorithm, KDF, random salt, unique IV, iteration count, and ciphertext. The password and original message are never saved in browser storage or sent to a server.</span></p>
    </section>
  </ToolLayout>;
}

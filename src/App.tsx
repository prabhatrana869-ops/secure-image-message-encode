import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent, DragEvent, KeyboardEvent } from "react";
import { validateImageDimensions } from "./image-validation.js";

const TextEncryptor = lazy(() => import("./features/text-encryption/TextEncryptor"));
const QRStudio = lazy(() => import("./features/qr/QRStudio"));
import {
  HEADER_SIZE,
  ENCRYPTED_HEADER_SIZE,
  encodeContainer,
  embedBits,
  extractContainer,
  decodeContainer,
  decodePngRgb,
  validateImageFile,
} from "./features/steganography/engine";

type Mode = "encode" | "decode";
type Notice = { kind: "error" | "success" | "info"; text: string } | null;
type ImageState = { file: File; url: string; width: number; height: number };
type Container = ReturnType<typeof extractContainer>;

const PLATFORM_WARNING = "Some platforms compress images automatically. For best results, share the encoded PNG as an original file/document instead of sending it as a normal photo.";
const MAX_IMAGE_PIXELS = 16_000_000;

async function readImage(file: File): Promise<ImageState> {
  validateImageFile(file);
  await validateImageDimensions(file, MAX_IMAGE_PIXELS);
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const image = new Image();
    image.onload = () => {
      if (image.naturalWidth * image.naturalHeight > MAX_IMAGE_PIXELS) {
        URL.revokeObjectURL(url);
        reject(new Error("Images are limited to 16 megapixels to protect browser memory."));
        return;
      }
      resolve({ file, url, width: image.naturalWidth, height: image.naturalHeight });
    };
    image.onerror = () => { URL.revokeObjectURL(url); reject(new Error("This image could not be opened. Try a PNG, JPG, or WebP file.")); };
    image.src = url;
  });
}

function getRgb(image: HTMLImageElement, width: number, height: number): { canvas: HTMLCanvasElement; context: CanvasRenderingContext2D; imageData: ImageData; rgb: Uint8Array } {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const context = canvas.getContext("2d", { willReadFrequently: true });
  if (!context) throw new Error("This browser cannot process the selected image.");
  context.drawImage(image, 0, 0, width, height);
  const imageData = context.getImageData(0, 0, width, height);
  const rgb = new Uint8Array(width * height * 3);
  for (let src = 0, dst = 0; src < imageData.data.length; src += 4) {
    rgb[dst++] = imageData.data[src];
    rgb[dst++] = imageData.data[src + 1];
    rgb[dst++] = imageData.data[src + 2];
  }
  return { canvas, context, imageData, rgb };
}

function setRgb(imageData: ImageData, rgb: Uint8Array | Uint8ClampedArray): void {
  for (let src = 0, dst = 0; src < imageData.data.length; src += 4) {
    imageData.data[src] = rgb[dst++];
    imageData.data[src + 1] = rgb[dst++];
    imageData.data[src + 2] = rgb[dst++];
  }
}

function makePng(image: ImageState, container: Uint8Array): Promise<Blob> {
  return new Promise((resolve, reject) => {
    const source = new Image();
    source.onload = () => {
      try {
        const { canvas, context, imageData, rgb } = getRgb(source, image.width, image.height);
        const embedded = embedBits(rgb, container);
        setRgb(imageData, embedded);
        context.putImageData(imageData, 0, 0);
        canvas.toBlob((blob) => blob ? resolve(blob) : reject(new Error("The browser could not create a PNG.")), "image/png");
      } catch (error) { reject(error); }
    };
    source.onerror = () => reject(new Error("The selected image could not be read."));
    source.src = image.url;
  });
}

function fileFromDrop(event: DragEvent<HTMLElement>): File | null {
  event.preventDefault();
  return event.dataTransfer.files.item(0);
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

async function sha256(blob: Blob): Promise<string | null> {
  if (!globalThis.crypto?.subtle) return null;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function ImageHome() {
  const [mode, setMode] = useState<Mode>(() => window.location.hash === "#decode" ? "decode" : "encode");
  const [source, setSource] = useState<ImageState | null>(null);
  const [message, setMessage] = useState("");
  const [passwordEnabled, setPasswordEnabled] = useState(false);
  const [password, setPassword] = useState("");
  const [encodedUrl, setEncodedUrl] = useState<string | null>(null);
  const [encodedHash, setEncodedHash] = useState<string | null>(null);
  const [shareCopied, setShareCopied] = useState(false);
  const [encodeNotice, setEncodeNotice] = useState<Notice>(null);
  const [encodeBusy, setEncodeBusy] = useState(false);
  const [receiver, setReceiver] = useState<ImageState | null>(null);
  const [receiverContainer, setReceiverContainer] = useState<Container | null>(null);
  const [decodePassword, setDecodePassword] = useState("");
  const [recovered, setRecovered] = useState<string | null>(null);
  const [decodeNotice, setDecodeNotice] = useState<Notice>(null);
  const [decodeBusy, setDecodeBusy] = useState(false);
  const [receiverHash, setReceiverHash] = useState<string | null>(null);
  const encodeInput = useRef<HTMLInputElement>(null);
  const decodeInput = useRef<HTMLInputElement>(null);
  const byteCount = useMemo(() => new TextEncoder().encode(message).length, [message]);
  const rawCapacity = source ? Math.floor(source.width * source.height * 3 / 8) : 0;
  const messageCapacity = Math.max(0, rawCapacity - (passwordEnabled ? ENCRYPTED_HEADER_SIZE + 16 : HEADER_SIZE));
  const usage = messageCapacity ? Math.min(100, byteCount / messageCapacity * 100) : 0;

  useEffect(() => () => { if (source) URL.revokeObjectURL(source.url); }, [source]);
  useEffect(() => () => { if (receiver) URL.revokeObjectURL(receiver.url); }, [receiver]);
  useEffect(() => () => { if (encodedUrl) URL.revokeObjectURL(encodedUrl); }, [encodedUrl]);

  function switchMode(nextMode: Mode) {
    if (nextMode === mode) return;
    if (mode === "encode") { setMessage(""); setPassword(""); }
    else { setDecodePassword(""); setRecovered(null); }
    setMode(nextMode);
  }

  function downloadRecovered() {
    if (recovered === null) return;
    const url = URL.createObjectURL(new Blob([recovered], { type: "text/plain;charset=utf-8" }));
    const anchor = document.createElement("a");
    anchor.href = url; anchor.download = "pixel-secret-message.txt"; anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function selectSource(file?: File | null) {
    if (!file) return;
    try {
      const next = await readImage(file);
      if (encodedUrl) {
        URL.revokeObjectURL(encodedUrl);
        setEncodedUrl(null);
        setEncodedHash(null);
      }
      setSource(next);
      setEncodeNotice({ kind: "info", text: "Image ready. Its dimensions will be preserved in the PNG output." });
    } catch (error) { setEncodeNotice({ kind: "error", text: (error as Error).message }); }
  }

  async function selectReceiver(file?: File | null) {
    if (!file) return;
    try {
      const next = await readImage(file);
      setReceiver(next);
      setReceiverContainer(null);
      setRecovered(null);
      setDecodePassword("");
      setDecodeNotice({ kind: "info", text: "Reading image and checking for a Pixel Secret payload…" });
      setDecodeBusy(true);
      let container: Container;
      try {
        if (file.type === "image/png" || file.name.toLowerCase().endsWith(".png")) {
          container = extractContainer(await decodePngRgb(file));
        } else {
          const image = new Image();
          image.src = next.url;
          await image.decode();
          container = extractContainer(getRgb(image, next.width, next.height).rgb);
        }
      } catch (error) {
        throw new Error((error as Error).message.includes("No StegoShield")
          ? "No compatible Pixel Secret payload was found. Use the unchanged PNG created by this app."
          : (error as Error).message);
      }
      setReceiverContainer(container);
      setReceiverHash(await sha256(file));
      setDecodeNotice({ kind: "success", text: container.encrypted ? "Encrypted payload found. Enter its password to decode." : "Payload found. Ready to decode." });
    } catch (error) {
      setReceiverContainer(null);
      setDecodeNotice({ kind: "error", text: (error as Error).message });
    } finally { setDecodeBusy(false); }
  }

  async function encode() {
    setEncodeBusy(true);
    setEncodeNotice({ kind: "info", text: "Preparing payload and checking image capacity…" });
    try {
      if (!source) throw new Error("Choose a cover image first.");
      if (!message.trim()) throw new Error("Enter a message to hide.");
      if (passwordEnabled && !password) throw new Error("Enter a password. Encryption will not be skipped.");
      if (byteCount > messageCapacity) throw new Error(`This message needs ${formatBytes(byteCount)}; this image can hold about ${formatBytes(messageCapacity)} with the selected options.`);
      const container = await encodeContainer(message, { password: passwordEnabled ? password : "" });
      setEncodeNotice({ kind: "info", text: "Embedding payload and creating the lossless PNG…" });
      const blob = await makePng(source, container);
      const nextUrl = URL.createObjectURL(blob);
      setEncodedUrl(nextUrl);
      setEncodedHash(await sha256(blob));
      setShareCopied(false);
      setEncodeNotice({ kind: "success", text: "Encoded PNG created. Download the file and share it as an original document." });
    } catch (error) { setEncodeNotice({ kind: "error", text: (error as Error).message }); }
    finally { setEncodeBusy(false); }
  }

  async function decode() {
    if (!receiverContainer) return;
    setDecodeBusy(true);
    setDecodeNotice({ kind: "info", text: "Authenticating payload and decoding text…" });
    setRecovered(null);
    try {
      const result = await decodeContainer(receiverContainer, decodePassword);
      setRecovered(result);
      setDecodeNotice({ kind: "success", text: "Message decoded successfully." });
    } catch (error) { setDecodeNotice({ kind: "error", text: (error as Error).message }); }
    finally { setDecodeBusy(false); }
  }

  function resetEncode() {
    setSource(null); setMessage(""); setPassword(""); setPasswordEnabled(false);
    setEncodedUrl(null); setEncodedHash(null); setEncodeNotice(null);
    if (encodeInput.current) encodeInput.current.value = "";
  }

  function resetDecode() {
    setReceiver(null); setReceiverContainer(null); setRecovered(null); setDecodePassword("");
    setReceiverHash(null); setDecodeNotice(null);
    if (decodeInput.current) decodeInput.current.value = "";
  }

  async function copyText(value: string, success: string, setNotice: (notice: Notice) => void) {
    try { await navigator.clipboard.writeText(value); setNotice({ kind: "success", text: success }); }
    catch { setNotice({ kind: "error", text: "Clipboard access is unavailable. Select and copy the text manually." }); }
  }

  const sharingNote = `Pixel Secret 2.0 image attached. Open the website, choose Decode, and upload this original PNG.${encodedHash ? `\nSHA-256: ${encodedHash}` : ""}${passwordEnabled ? "\nThis message is password-protected. I will share the password separately." : ""}\n\n${PLATFORM_WARNING}`;

  function zoneKey(event: KeyboardEvent<HTMLLabelElement>, input: HTMLInputElement | null) {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); input?.click(); }
  }
  function allowDrop(event: DragEvent<HTMLLabelElement>) { event.preventDefault(); event.currentTarget.classList.add("drop-active"); }

  return <div className="min-h-screen bg-ink text-white">
    <header className="site-header">
      <a className="brand" href="#home" onClick={() => switchMode("encode")} aria-label="Pixel Secret home"><span className="brand-icon">P</span><span>PIXEL SECRET <b>2.0</b></span></a>
      <nav aria-label="Main navigation">
        <a href="#home" onClick={() => switchMode("encode")}>Home</a><a href="#encode" onClick={() => switchMode("encode")}>Encode</a><a href="#decode" onClick={() => switchMode("decode")}>Decode</a><a href="/text-encrypt">Text Encrypt</a><a href="/qr-generator">QR Studio</a><a href="#how-it-works">How It Works</a><a href="#security">Security</a><a href="#about">About</a>
      </nav>
      <span className="private-mark"><i /> LOCAL & PRIVATE</span>
    </header>

    <main id="home">
      <section className="hero section-wrap">
        <p className="eyebrow">PRIVATE BY DESIGN <span>·</span> BROWSER-BASED</p>
        <h1>Your Message.<br /><em>Hidden in Plain Sight.</em></h1>
        <p className="hero-lede">Hide private messages inside ordinary images. Share them anywhere. Decode them whenever you need.</p>
        <div className="hero-actions"><a href="#encode" className="button button-light" onClick={() => switchMode("encode")}>Encode Secret <span>↗</span></a><a href="#decode" className="button button-outline" onClick={() => switchMode("decode")}>Decode Secret <span>⌕</span></a></div>
        <div className="hero-proof"><span>NO ACCOUNT</span><span>NO MESSAGE SERVER</span><span>YOUR FILES STAY HERE</span></div>
      </section>

      <section className="workspace section-wrap" id="workspace" aria-label={`${mode} a private message`}>
        <span id="encode" className="workflow-anchor" aria-hidden="true" /><span id="decode" className="workflow-anchor" aria-hidden="true" />
        <div className="workspace-heading"><div><p className="eyebrow">{mode === "encode" ? "01 / ENCODE" : "02 / DECODE"}</p><h2>{mode === "encode" ? "Hide a message" : "Reveal a message"}</h2></div><div className="mode-switch" role="tablist" aria-label="Choose workflow"><button role="tab" aria-selected={mode === "encode"} className={mode === "encode" ? "selected" : ""} onClick={() => switchMode("encode")}>Encode</button><button role="tab" aria-selected={mode === "decode"} className={mode === "decode" ? "selected" : ""} onClick={() => switchMode("decode")}>Decode</button></div></div>

        {mode === "encode" ? <div className="form-grid">
          <div>
            <label className="field-title" htmlFor="encode-file">01 — Choose an image</label>
            <label htmlFor="encode-file" className="dropzone" tabIndex={0} role="button" onKeyDown={(event) => zoneKey(event, encodeInput.current)} onDragEnter={allowDrop} onDragOver={allowDrop} onDragLeave={(event) => event.currentTarget.classList.remove("drop-active")} onDrop={(event) => { event.preventDefault(); event.currentTarget.classList.remove("drop-active"); void selectSource(fileFromDrop(event)); }}>
              <input ref={encodeInput} id="encode-file" type="file" accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp" onChange={(event: ChangeEvent<HTMLInputElement>) => void selectSource(event.target.files?.[0])} />
              {source ? <img src={source.url} alt="Selected cover image" className="preview-image" /> : <span className="upload-glyph">↑</span>}
              <strong>{source ? source.file.name : <>Drop your image here or <span>browse files</span></>}</strong><small>PNG, JPG, WebP · PNG output · dimensions preserved</small>
            </label>
            {source && <div className="capacity-card"><div className="capacity-meta"><span>{source.width} × {source.height}px</span><span>{formatBytes(messageCapacity)} message capacity</span></div><div className="capacity-track"><span style={{ width: `${usage}%` }} /></div><div className="capacity-meta subtle"><span>Message size {formatBytes(byteCount)}</span><span>{usage.toFixed(1)}% used</span></div></div>}
          </div>
          <div>
            <label className="field-title" htmlFor="secret-message">02 — Your secret message</label>
            <textarea id="secret-message" rows={6} maxLength={200000} placeholder="Write your private message…" value={message} onChange={(event) => setMessage(event.target.value)} />
            <div className="capacity-meta subtle message-meta"><span>UTF-8 text · spaces, symbols, Hindi and emoji supported</span><span>{formatBytes(byteCount)}</span></div>
            <label className="encrypt-choice"><input type="checkbox" checked={passwordEnabled} onChange={(event) => setPasswordEnabled(event.target.checked)} /><span className="toggle" /><span><b>Password protection</b></span><span className="optional">OPTIONAL</span></label>
            {passwordEnabled && <div className="password-entry"><label className="field-title" htmlFor="encode-password">03 — Encryption password</label><input id="encode-password" type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Use a long, unique password" /><small>Share this password separately. It is never included in the image note.</small></div>}
            <div className="actions-row"><button className="button button-light button-full" onClick={() => void encode()} disabled={encodeBusy}>{encodeBusy ? "Encoding locally…" : "Encode Secret ↗"}</button><button className="button button-quiet" onClick={resetEncode}>Reset</button></div>
            <NoticeView notice={encodeNotice} />
          </div>
        </div> : <div className="form-grid decode-grid">
          <div>
            <label className="field-title" htmlFor="decode-file">01 — Choose the encoded PNG</label>
            <label htmlFor="decode-file" className="dropzone" tabIndex={0} role="button" onKeyDown={(event) => zoneKey(event, decodeInput.current)} onDragEnter={allowDrop} onDragOver={allowDrop} onDragLeave={(event) => event.currentTarget.classList.remove("drop-active")} onDrop={(event) => { event.preventDefault(); event.currentTarget.classList.remove("drop-active"); void selectReceiver(fileFromDrop(event)); }}>
              <input ref={decodeInput} id="decode-file" type="file" accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp" onChange={(event: ChangeEvent<HTMLInputElement>) => void selectReceiver(event.target.files?.[0])} />
              {receiver ? <img src={receiver.url} alt="Selected image to decode" className="preview-image" /> : <span className="upload-glyph">↑</span>}
              <strong>{receiver ? receiver.file.name : <>Drop an image here or <span>browse files</span></>}</strong><small>Use the unchanged PNG created by Pixel Secret</small>
            </label>
            {receiverHash && <p className="hash-line"><b>SHA-256</b><code>{receiverHash}</code></p>}
          </div>
          <div>
            {receiverContainer?.encrypted && <><label className="field-title" htmlFor="decode-password">02 — Enter the password</label><input id="decode-password" type="password" autoComplete="current-password" value={decodePassword} onChange={(event) => setDecodePassword(event.target.value)} placeholder="Message password" /></>}
            {receiverContainer && <p className="format-note">Pixel Secret payload v{receiverContainer.version} detected · {receiverContainer.encrypted ? "Password protected" : "Not encrypted"}</p>}
            <div className="actions-row"><button className="button button-light button-full" onClick={() => void decode()} disabled={decodeBusy || !receiverContainer}>{decodeBusy ? "Decoding locally…" : "Decode Secret ⌕"}</button><button className="button button-quiet" onClick={resetDecode}>Reset</button></div>
            <NoticeView notice={decodeNotice} />
            {recovered !== null && <div className="recovered-card"><label className="field-title" htmlFor="recovered-message">Recovered message</label><textarea id="recovered-message" rows={6} readOnly value={recovered} /><div className="actions-row"><button className="button button-outline" onClick={() => void copyText(recovered, "Message copied to clipboard.", setDecodeNotice)}>Copy message</button><button className="button button-quiet" onClick={downloadRecovered}>Download .txt</button></div></div>}
          </div>
        </div>}

        {mode === "encode" && encodedUrl && <div className="output-card"><div><p className="eyebrow">READY TO SHARE</p><h3>Your encoded PNG is ready</h3><p>Keep this file unchanged. Send it as an original file/document.</p></div><div className="output-actions"><a className="button button-light" href={encodedUrl} download="pixel-secret-encoded.png">Download PNG ↓</a><button className="button button-outline" onClick={() => void copyText(sharingNote, "Sharing note copied. No secret or password is included.", setEncodeNotice).then(() => setShareCopied(true))}>{shareCopied ? "Note copied ✓" : "Copy sharing note"}</button></div>{encodedHash && <p className="hash-line"><b>PNG SHA-256</b><code>{encodedHash}</code></p>}</div>}
        <div className="compat-warning"><span>!</span><p>{PLATFORM_WARNING} Resizing, screenshots, filters, or lossy conversion can destroy hidden data. Share the downloaded PNG as a file.</p></div>
      </section>

      <section className="info-section section-wrap" id="how-it-works"><p className="eyebrow">THE PROCESS</p><h2>Three steps. No middleman.</h2><div className="info-grid"><article><span>01</span><h3>Choose & write</h3><p>Select a PNG, JPG, or WebP cover image, then write the message. The browser keeps the source image dimensions.</p></article><article><span>02</span><h3>Protect & encode</h3><p>Optionally encrypt with AES-256-GCM, then place the versioned payload into RGB least-significant bits and export a PNG.</p></article><article><span>03</span><h3>Share & decode</h3><p>Send the original PNG file. On any compatible device, upload it to this site and decode it with the password if required.</p></article></div></section>

      <section className="security-section section-wrap" id="security"><div><p className="eyebrow">SECURITY & PRIVACY</p><h2>Hidden is not the same as encrypted.</h2><p>Steganography conceals that a message exists. Password encryption protects the message contents. Use both when privacy matters: choose a strong, unique password and share it through a separate channel.</p></div><div className="security-points"><p><b>Local processing</b><span>Images, messages, and passwords are processed in this browser. This app does not send them to a server or store them in accounts, databases, browser storage, or cookies.</span></p><p><b>Authenticated encryption</b><span>Password mode uses AES-256-GCM with a random salt and nonce and PBKDF2-SHA-256 key derivation. A wrong password or altered ciphertext fails authentication.</span></p><p><b>Transfer limits</b><span>PNG preserves the embedded pixel bits. Other image formats and platforms can transform pixels; universal survival is not guaranteed. Browser JavaScript cannot guarantee secure erasure from memory.</span></p></div></section>

      <section className="about-section section-wrap" id="about"><p className="eyebrow">ABOUT PIXEL SECRET 2.0</p><h2>A private tool, not a messenger.</h2><p>No registration. No contacts. No chat history. Pixel Secret creates a self-contained image file that carries its own payload. You control where the image goes and who receives the password.</p><div className="about-badges"><span>OPEN FORMAT</span><span>NO DATABASE</span><span>FREE TO USE</span></div></section>
    </main>

    <footer className="site-footer"><a className="brand" href="#home"><span className="brand-icon">P</span><span>PIXEL SECRET <b>2.0</b></span></a><span>Private by design · Processed on your device</span></footer>
  </div>;
}

function NoticeView({ notice }: { notice: Notice }) {
  if (!notice) return null;
  return <p className={`notice notice-${notice.kind}`} role={notice.kind === "error" ? "alert" : "status"} aria-live="polite">{notice.text}</p>;
}

function App() {
  const path = window.location.pathname.replace(/\/$/, "") || "/";
  if (path === "/text-encrypt") return <Suspense fallback={<p className="tool-loading">Opening text encryptor…</p>}><TextEncryptor /></Suspense>;
  if (path === "/qr-generator") return <Suspense fallback={<p className="tool-loading">Opening QR Studio…</p>}><QRStudio /></Suspense>;
  return <ImageHome />;
}

export default App;

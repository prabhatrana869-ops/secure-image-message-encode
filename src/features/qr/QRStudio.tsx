import { useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import QRCodeStyling from "qr-code-styling";
import { BrowserQRCodeReader } from "@zxing/browser";
import { decryptText, encryptText, generatePassword } from "../text-encryption/crypto";
import { validateImageDimensions } from "../../image-validation.js";
import { ToolLayout } from "../../components/ToolLayout";

type QRType = "text" | "url" | "email" | "phone" | "wifi" | "contact" | "whatsapp" | "secret";
type QRTab = "generate" | "scan";
type FieldMap = Record<string, string>;
type FrameStyle = "none" | "border" | "captioned";

const QR_NAMES: Record<QRType, string> = {
  text: "Plain text", url: "Website URL", email: "Email", phone: "Phone number",
  wifi: "Wi-Fi access", contact: "Contact card", whatsapp: "WhatsApp chat", secret: "Secret QR",
};

const DEFAULT_FIELDS: FieldMap = {
  text: "", url: "", email: "", subject: "", body: "", phone: "", ssid: "", wifiPassword: "", wifiSecurity: "WPA", hidden: "false",
  firstName: "", lastName: "", organization: "", contactPhone: "", contactEmail: "", website: "", whatsappPhone: "", whatsappMessage: "", secretText: "", secretPassword: "",
};

function escapeWifi(value: string): string {
  return value.replace(/[\\;,:"\\]/g, "\\$&");
}

function makePayload(type: QRType, fields: FieldMap): string {
  const required = (key: string, label: string) => {
    const value = fields[key]?.trim();
    if (!value) throw new Error(`${label} is required.`);
    return value;
  };
  switch (type) {
    case "text": return required("text", "Text");
    case "url": {
      const input = required("url", "Website URL");
      const normalized = /^https?:\/\//i.test(input) ? input : `https://${input}`;
      let parsed: URL;
      try { parsed = new URL(normalized); }
      catch { throw new Error("Enter a valid website URL using http or https."); }
      if (!(["http:", "https:"].includes(parsed.protocol)) || !parsed.hostname.includes(".")) throw new Error("Enter a valid website URL using http or https.");
      return parsed.toString();
    }
    case "email": {
      const email = required("email", "Email address");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("Enter a valid email address.");
      const params = new URLSearchParams();
      if (fields.subject) params.set("subject", fields.subject);
      if (fields.body) params.set("body", fields.body);
      return `mailto:${email}${params.size ? `?${params.toString()}` : ""}`;
    }
    case "phone": {
      const phone = required("phone", "Phone number");
      if (!/^\+?[\d ().-]{5,24}$/.test(phone)) throw new Error("Enter a valid phone number.");
      return `tel:${phone.replace(/[ ().-]/g, "")}`;
    }
    case "wifi": {
      const ssid = required("ssid", "Network name");
      const security = fields.wifiSecurity === "nopass" ? "nopass" : fields.wifiSecurity;
      if (security !== "nopass" && !fields.wifiPassword) throw new Error("Enter the Wi-Fi password, or choose No password.");
      return `WIFI:T:${security};S:${escapeWifi(ssid)};${security === "nopass" ? "" : `P:${escapeWifi(fields.wifiPassword)};`}H:${fields.hidden === "true" ? "true" : "false"};;`;
    }
    case "contact": {
      const first = fields.firstName.trim(), last = fields.lastName.trim();
      if (!first && !last) throw new Error("Enter at least a first or last name.");
      if (fields.contactEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(fields.contactEmail)) throw new Error("Enter a valid contact email address.");
      if (fields.website) {
        try {
          const website = new URL(/^https?:\/\//i.test(fields.website) ? fields.website : `https://${fields.website}`);
          if (website.protocol !== "https:" && website.protocol !== "http:") throw new Error();
        } catch { throw new Error("Enter a valid contact website URL."); }
      }
      const escapeVcard = (value: string) => value.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/,/g, "\\,").replace(/;/g, "\\;");
      return ["BEGIN:VCARD", "VERSION:3.0", `N:${escapeVcard(last)};${escapeVcard(first)};;;`, `FN:${escapeVcard(`${first} ${last}`.trim())}`,
        fields.organization && `ORG:${escapeVcard(fields.organization)}`, fields.contactPhone && `TEL;TYPE=CELL:${escapeVcard(fields.contactPhone)}`,
        fields.contactEmail && `EMAIL:${escapeVcard(fields.contactEmail)}`, fields.website && `URL:${escapeVcard(fields.website)}`, "END:VCARD"].filter(Boolean).join("\r\n");
    }
    case "whatsapp": {
      const phone = required("whatsappPhone", "WhatsApp phone number").replace(/\D/g, "");
      if (phone.length < 7 || phone.length > 15) throw new Error("Enter a phone number with country code (7–15 digits).");
      return `https://wa.me/${phone}${fields.whatsappMessage ? `?text=${encodeURIComponent(fields.whatsappMessage)}` : ""}`;
    }
    case "secret": return required("secretText", "Private message");
  }
}

function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:";
  } catch { return false; }
}

function getUrlWarning(value: string): string {
  try {
    const url = new URL(value);
    const hostname = url.hostname.toLowerCase();
    const warnings: string[] = [];
    if (url.username || url.password) warnings.push("contains embedded credentials");
    if (hostname.includes("xn--")) warnings.push("uses an internationalized/punycode domain");
    const privateIpv4 = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(hostname);
    if (hostname === "localhost" || hostname.endsWith(".local") || hostname.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || privateIpv4) {
      warnings.push("points to a local or IP-address host");
    }
    if (url.protocol === "http:") warnings.push("does not use encrypted HTTPS");
    return warnings.length ? `Caution: this link ${warnings.join(" and ")}. Verify the destination before opening it.` : "";
  } catch { return ""; }
}

function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function frameSvg(source: string, frame: FrameStyle, caption: string, foreground: string, background: string): Blob {
  const documentSvg = new DOMParser().parseFromString(source, "image/svg+xml");
  const svg = documentSvg.documentElement;
  if (svg.localName !== "svg" || documentSvg.querySelector("parsererror")) throw new Error("Could not prepare the SVG export.");
  const [viewX, viewY, rawWidth, rawHeight] = (svg.getAttribute("viewBox") ?? "0 0 300 300").split(/[ ,]+/).map(Number);
  const width = rawWidth || 300, height = rawHeight || 300;
  const padding = frame === "none" && !caption ? 0 : 22;
  const captionHeight = caption ? 48 : 0;
  svg.setAttribute("viewBox", `${viewX - padding} ${viewY - padding} ${width + padding * 2} ${height + padding * 2 + captionHeight}`);
  svg.setAttribute("width", String(width + padding * 2));
  svg.setAttribute("height", String(height + padding * 2 + captionHeight));

  const backgroundRect = documentSvg.createElementNS("http://www.w3.org/2000/svg", "rect");
  backgroundRect.setAttribute("x", String(viewX - padding));
  backgroundRect.setAttribute("y", String(viewY - padding));
  backgroundRect.setAttribute("width", String(width + padding * 2));
  backgroundRect.setAttribute("height", String(height + padding * 2 + captionHeight));
  backgroundRect.setAttribute("fill", background);
  svg.insertBefore(backgroundRect, svg.firstChild);

  if (frame !== "none") {
    const border = documentSvg.createElementNS("http://www.w3.org/2000/svg", "rect");
    border.setAttribute("x", String(viewX - padding / 2));
    border.setAttribute("y", String(viewY - padding / 2));
    border.setAttribute("width", String(width + padding));
    border.setAttribute("height", String(height + padding + captionHeight));
    border.setAttribute("rx", "8");
    border.setAttribute("fill", "none");
    border.setAttribute("stroke", foreground);
    border.setAttribute("stroke-width", frame === "captioned" ? "3" : "1.5");
    svg.appendChild(border);
  }
  if (caption) {
    const text = documentSvg.createElementNS("http://www.w3.org/2000/svg", "text");
    text.setAttribute("x", String(viewX + width / 2));
    text.setAttribute("y", String(viewY + height + padding + 30));
    text.setAttribute("text-anchor", "middle");
    text.setAttribute("font-family", "Arial, sans-serif");
    text.setAttribute("font-size", "16");
    text.setAttribute("font-weight", "600");
    text.setAttribute("fill", foreground);
    text.textContent = caption;
    svg.appendChild(text);
  }
  return new Blob([new XMLSerializer().serializeToString(svg)], { type: "image/svg+xml;charset=utf-8" });
}

async function exportQr(qr: QRCodeStyling, extension: "svg" | "png" | "jpeg", frame: FrameStyle, caption: string, foreground: string, background: string) {
  const raw = await qr.getRawData("svg");
  if (!(raw instanceof Blob)) throw new Error("The QR image could not be exported.");
  const svgBlob = frameSvg(await raw.text(), frame, caption, foreground, background);
  if (extension === "svg") {
    saveBlob(svgBlob, `pixel-secret-qr.${extension}`);
    return;
  }
  const image = new Image();
  const svgUrl = URL.createObjectURL(svgBlob);
  try {
    await new Promise<void>((resolve, reject) => {
      image.onload = () => resolve();
      image.onerror = () => reject(new Error("The QR image could not be converted for download."));
      image.src = svgUrl;
    });
    const canvas = document.createElement("canvas");
    canvas.width = image.naturalWidth;
    canvas.height = image.naturalHeight;
    const context = canvas.getContext("2d");
    if (!context) throw new Error("This browser cannot create image downloads.");
    context.fillStyle = background;
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(image, 0, 0);
    const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, extension === "jpeg" ? "image/jpeg" : "image/png", 0.94));
    if (!blob) throw new Error("The browser could not create the image download.");
    saveBlob(blob, `pixel-secret-qr.${extension === "jpeg" ? "jpg" : extension}`);
  } finally {
    URL.revokeObjectURL(svgUrl);
  }
}

export default function QRStudio() {
  const [tab, setTab] = useState<QRTab>("generate");
  const [type, setType] = useState<QRType>("text");
  const [fields, setFields] = useState<FieldMap>(DEFAULT_FIELDS);
  const [secretPayload, setSecretPayload] = useState("");
  const [passwordProtection, setPasswordProtection] = useState(false);
  const [protectionPassword, setProtectionPassword] = useState("");
  const [notice, setNotice] = useState("");
  const [scannerError, setScannerError] = useState("");
  const [foreground, setForeground] = useState("#111111");
  const [background, setBackground] = useState("#ffffff");
  const [pattern, setPattern] = useState("square");
  const [size, setSize] = useState(320);
  const [correction, setCorrection] = useState("Q");
  const [frame, setFrame] = useState<FrameStyle>("none");
  const [caption, setCaption] = useState("");
  const [logo, setLogo] = useState("");
  const [logoSize, setLogoSize] = useState(0.22);
  const [secretBusy, setSecretBusy] = useState(false);
  const [scanText, setScanText] = useState("");
  const [scanPassword, setScanPassword] = useState("");
  const [revealedSecret, setRevealedSecret] = useState("");
  const [cameraRunning, setCameraRunning] = useState(false);
  const [cameras, setCameras] = useState<MediaDeviceInfo[]>([]);
  const [cameraId, setCameraId] = useState("");
  const previewRef = useRef<HTMLDivElement>(null);
  const qrRef = useRef<QRCodeStyling | null>(null);
  const videoRef = useRef<HTMLVideoElement>(null);
  const controlsRef = useRef<{ stop: () => void } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const readerRef = useRef<BrowserQRCodeReader | null>(null);
  if (!readerRef.current) readerRef.current = new BrowserQRCodeReader();

  const draft = useMemo(() => {
    if (type === "secret") return "";
    try { return makePayload(type, fields); } catch { return ""; }
  }, [fields, type]);
  const qrData = type === "secret" || passwordProtection ? secretPayload : draft;
  const payloadTooLarge = new TextEncoder().encode(qrData).length > 1200;
  const secretPackage = useMemo(() => {
    if (!scanText) return null;
    try {
      const value = JSON.parse(scanText);
      return value?.format === "pixel-secret-encrypted-text" ? value as unknown : null;
    } catch { return null; }
  }, [scanText]);

  useEffect(() => {
    if (!previewRef.current || !qrData || payloadTooLarge) {
      qrRef.current = null;
      if (previewRef.current) previewRef.current.replaceChildren();
      return;
    }
    const options = {
      width: size, height: size, margin: Math.max(24, Math.round(size * 0.1)), data: qrData, type: "svg" as const,
      qrOptions: { errorCorrectionLevel: correction as "L" | "M" | "Q" | "H" },
      dotsOptions: { color: foreground, type: pattern as "dots" | "rounded" | "classy" | "classy-rounded" | "square" | "extra-rounded" },
      cornersSquareOptions: { color: foreground, type: "square" as const },
      cornersDotOptions: { color: foreground, type: "square" as const },
      backgroundOptions: { color: background },
      image: logo || undefined,
      imageOptions: { imageSize: logoSize, hideBackgroundDots: true, margin: 4, saveAsBlob: false },
    };
    try {
      if (!qrRef.current) {
        qrRef.current = new QRCodeStyling(options);
        previewRef.current.replaceChildren();
        qrRef.current.append(previewRef.current);
      } else {
        qrRef.current.update(options);
      }
    } catch (error) {
      setNotice((error as Error).message || "This content is too large for the selected QR settings.");
    }
  }, [background, correction, foreground, logo, logoSize, pattern, payloadTooLarge, qrData, size, tab]);

  useEffect(() => () => controlsRef.current?.stop(), []);

  function setField(key: string, value: string) {
    setFields((current) => ({ ...current, [key]: value }));
    setNotice("");
    setSecretPayload("");
  }

  async function generateProtectedQr() {
    setSecretBusy(true);
    setNotice("");
    try {
      const message = makePayload(type, fields);
      if (new TextEncoder().encode(message).length > 650) throw new Error("Password-protected QR content is limited to 650 UTF-8 bytes so it remains scannable.");
      if (!protectionPassword) throw new Error("Enter or generate a password before protecting this QR.");
      const encrypted = await encryptText(message, protectionPassword);
      const packed = JSON.stringify(encrypted);
      if (new TextEncoder().encode(packed).length > 1200) throw new Error("This protected content is too large for a reliable QR. Shorten it to 650 UTF-8 bytes or less.");
      setSecretPayload(packed);
      setNotice("Password-protected QR generated. Share the password separately; it is not embedded in the code.");
    } catch (error) { setNotice((error as Error).message); }
    finally { setSecretBusy(false); }
  }

  async function generateSecret() {
    setSecretBusy(true);
    setNotice("");
    try {
      const message = makePayload("secret", fields);
      if (new TextEncoder().encode(message).length > 650) throw new Error("Secret QR messages are limited to 650 UTF-8 bytes so the encrypted QR remains scannable.");
      if (!fields.secretPassword) throw new Error("Enter or generate a password before creating a Secret QR.");
      const encrypted = await encryptText(message, fields.secretPassword);
      const packed = JSON.stringify(encrypted);
      if (new TextEncoder().encode(packed).length > 1200) throw new Error("This encrypted message is too large for a reliable QR. Shorten it to 650 UTF-8 bytes or less.");
      setSecretPayload(packed);
      setNotice("Password-protected QR generated. Share the password separately; it is not embedded in the code.");
    } catch (error) { setNotice((error as Error).message); }
    finally { setSecretBusy(false); }
  }

  function handleGenerate() {
    try {
      if (type !== "secret") makePayload(type, fields);
      else if (!secretPayload) throw new Error("Encrypt the private message to create its Secret QR.");
      if (payloadTooLarge) throw new Error("This content is too large for a reliable QR. Shorten it to 1,200 UTF-8 bytes or less.");
      setNotice("QR preview is ready. Test the code with another device before sharing.");
    } catch (error) { setNotice((error as Error).message); }
  }

  async function chooseLogo(file?: File) {
    if (!file) return;
    if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) { setNotice("Choose a raster PNG, JPG, or WebP logo image; SVG logos are not accepted."); return; }
    if (file.size > 2_000_000) { setNotice("Logo images must be smaller than 2 MB."); return; }
    try { await validateImageDimensions(file, 16_000_000); }
    catch (error) { setNotice((error as Error).message); return; }
    const reader = new FileReader();
    reader.onload = () => setLogo(String(reader.result));
    reader.onerror = () => setNotice("This logo image could not be read.");
    reader.readAsDataURL(file);
  }

  async function download(extension: "svg" | "png" | "jpeg") {
    if (!qrRef.current) { setNotice("Enter valid content to create a QR code first."); return; }
    try {
      await exportQr(qrRef.current, extension, frame, caption.trim(), foreground, background);
      setNotice(`${extension.toUpperCase()} download created.`);
    } catch (error) { setNotice((error as Error).message); }
  }

  async function startCamera(deviceOverride?: string) {
    if (!videoRef.current || !readerRef.current) return;
    setScannerError("");
    try {
      const selectedCamera = deviceOverride ?? cameraId;
      const controls = await readerRef.current.decodeFromVideoDevice(selectedCamera || undefined, videoRef.current, (result) => {
        if (!result) return;
        setScanText(result.getText());
        setRevealedSecret("");
        setScanPassword("");
        setCameraRunning(false);
        controlsRef.current?.stop();
      });
      controlsRef.current = controls;
      setCameraRunning(true);
      const available = await BrowserQRCodeReader.listVideoInputDevices();
      setCameras(available);
      if (!cameraId) {
        const rear = available.find((device) => /back|rear|environment/i.test(device.label));
        if (rear) setCameraId(rear.deviceId);
      }
    } catch (error) {
      const name = (error as DOMException).name;
      setScannerError(name === "NotAllowedError" ? "Camera permission was denied. Allow camera access in your browser settings, then try again." : name === "NotFoundError" ? "No camera was found on this device." : name === "NotReadableError" ? "The camera is already in use by another application." : "Camera scanning needs HTTPS or localhost and an available camera.");
      controlsRef.current?.stop();
      setCameraRunning(false);
    }
  }

  function stopCamera() {
    controlsRef.current?.stop();
    controlsRef.current = null;
    setCameraRunning(false);
  }

  async function decodeImage(file?: File) {
    if (!file || !readerRef.current) return;
    setScannerError("");
    if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) {
      setScannerError("Choose a PNG, JPG, or WebP image containing a QR code.");
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setScannerError("QR images must be 10 MB or smaller.");
      return;
    }
    try {
      await validateImageDimensions(file, 16_000_000);
      const url = URL.createObjectURL(file);
      try {
        const image = new Image();
        image.src = url;
        await image.decode();
        if (image.naturalWidth * image.naturalHeight > 16_000_000) throw new Error("QR images are limited to 16 megapixels.");
        const result = await readerRef.current.decodeFromImageUrl(url);
        setScanText(result.getText());
        setRevealedSecret("");
        setScanPassword("");
      } finally { URL.revokeObjectURL(url); }
    } catch (error) {
      setScannerError((error as Error).message || "No readable QR code was found in that image. Try a clear, well-lit image with the full code visible.");
    } finally { if (fileInput.current) fileInput.current.value = ""; }
  }

  async function decryptSecret() {
    if (!secretPackage) return;
    try {
      const message = await decryptText(secretPackage, scanPassword);
      setRevealedSecret(message);
      setScannerError("");
    } catch (error) { setScannerError((error as Error).message); }
  }

  async function copyScan() {
    try { await navigator.clipboard.writeText(scanText); setScannerError("Copied decoded content."); }
    catch { setScannerError("Clipboard access is unavailable. Select and copy the decoded content manually."); }
  }

  function renderTypeFields() {
    const input = (key: string, label: string, placeholder = "", typeName = "text") => <label className="qr-field" key={key}><span>{label}</span><input type={typeName} value={fields[key]} onChange={(event) => setField(key, event.target.value)} placeholder={placeholder} /></label>;
    const textarea = (key: string, label: string, placeholder = "") => <label className="qr-field qr-field-wide" key={key}><span>{label}</span><textarea rows={3} value={fields[key]} onChange={(event) => setField(key, event.target.value)} placeholder={placeholder} /></label>;
    switch (type) {
      case "text": return textarea("text", "Text", "Write the content for this code…");
      case "url": return input("url", "Website URL", "https://example.com", "url");
      case "email": return <>{input("email", "Email address", "name@example.com", "email")}{input("subject", "Subject", "Optional subject")}{textarea("body", "Message", "Optional email message")}</>;
      case "phone": return input("phone", "Phone number", "+1 555 010 1234", "tel");
      case "wifi": return <>{input("ssid", "Network name (SSID)", "Home Wi-Fi")}{<label className="qr-field"><span>Security</span><select value={fields.wifiSecurity} onChange={(event) => setField("wifiSecurity", event.target.value)}><option value="WPA">WPA / WPA2 / WPA3</option><option value="WEP">WEP</option><option value="nopass">No password</option></select></label>}{fields.wifiSecurity !== "nopass" && input("wifiPassword", "Network password", "Wi-Fi password", "password")}<label className="qr-check"><input type="checkbox" checked={fields.hidden === "true"} onChange={(event) => setField("hidden", String(event.target.checked))} /> Hidden network</label></>;
      case "contact": return <>{input("firstName", "First name", "First name")}{input("lastName", "Last name", "Last name")}{input("organization", "Organization", "Optional company")}{input("contactPhone", "Phone", "+1 555 010 1234", "tel")}{input("contactEmail", "Email", "name@example.com", "email")}{input("website", "Website", "https://example.com", "url")}</>;
      case "whatsapp": return <>{input("whatsappPhone", "Phone with country code", "15550101234", "tel")}{textarea("whatsappMessage", "Pre-filled message", "Optional message")}</>;
      case "secret": return <>{textarea("secretText", "Private message", "This text is encrypted before it enters the QR code.")}{<label className="qr-field qr-field-wide"><span>Secret password</span><div className="password-control"><input type="password" autoComplete="new-password" value={fields.secretPassword} onChange={(event) => setField("secretPassword", event.target.value)} placeholder="Use a strong, unique password" /><button type="button" className="text-control" onClick={() => setField("secretPassword", generatePassword())}>Generate</button></div></label>}<p className="qr-hint qr-field-wide">Send this password to the recipient through a different channel. It is never included in the QR code.</p><button type="button" className="button button-light qr-field-wide" onClick={() => void generateSecret()} disabled={secretBusy}>{secretBusy ? "Encrypting locally…" : "Encrypt & create Secret QR"}</button></>;
    }
  }

  const typeNames = Object.keys(QR_NAMES) as QRType[];

  return <ToolLayout eyebrow="QR GENERATOR & SCANNER" title="Make a code. Keep control." description="Create practical QR codes with optional password protection, then scan codes with your camera or an image file.">
    <section className="tool-workspace qr-workspace" aria-label="QR generator and scanner">
      <div className="tool-tabs" role="tablist" aria-label="QR workflow"><button type="button" role="tab" aria-selected={tab === "generate"} className={tab === "generate" ? "selected" : ""} onClick={() => setTab("generate")}>Generate</button><button type="button" role="tab" aria-selected={tab === "scan"} className={tab === "scan" ? "selected" : ""} onClick={() => { stopCamera(); setTab("scan"); }}>Scan</button></div>

      {tab === "generate" ? <div className="qr-layout">
        <div className="qr-form">
          <label className="field-title" htmlFor="qr-type">QR content</label>
          <select id="qr-type" value={type} onChange={(event) => { setType(event.target.value as QRType); setSecretPayload(""); setPasswordProtection(false); setProtectionPassword(""); setNotice(""); }} className="qr-type-select">{typeNames.map((qrType) => <option value={qrType} key={qrType}>{QR_NAMES[qrType]}</option>)}</select>
          <div className="qr-input-grid">{renderTypeFields()}</div>
          {type !== "secret" && <>
            <label className="qr-check qr-protection-toggle"><input type="checkbox" checked={passwordProtection} onChange={(event) => { setPasswordProtection(event.target.checked); setSecretPayload(""); setNotice(""); }} /><span>Password protection</span><small>Optional</small></label>
            {passwordProtection && <div className="qr-protection-fields"><label className="qr-field"><span>Protection password</span><div className="password-control"><input type="password" autoComplete="new-password" value={protectionPassword} onChange={(event) => { setProtectionPassword(event.target.value); setSecretPayload(""); setNotice(""); }} placeholder="Use 12+ characters" /><button type="button" className="text-control" onClick={() => { try { setProtectionPassword(generatePassword()); setSecretPayload(""); setNotice(""); } catch (error) { setNotice((error as Error).message); } }}>Generate</button></div></label><p className="qr-hint">The password is not included in the QR. Share it separately. Use at least 12 UTF-8 bytes.</p></div>}
          </>}
          <button type="button" className="button button-outline" onClick={passwordProtection && type !== "secret" ? () => void generateProtectedQr() : handleGenerate} disabled={secretBusy}>{passwordProtection && type !== "secret" ? secretBusy ? "Encrypting locally…" : "Encrypt & create protected QR" : "Update preview"}</button>

          <div className="qr-customize">
            <p className="field-title">Appearance</p>
            <div className="qr-settings-grid">
              <label className="qr-setting"><span>Foreground</span><input type="color" value={foreground} onChange={(event) => setForeground(event.target.value)} /></label>
              <label className="qr-setting"><span>Background</span><input type="color" value={background} onChange={(event) => setBackground(event.target.value)} /></label>
              <label className="qr-setting"><span>Pattern</span><select value={pattern} onChange={(event) => setPattern(event.target.value)}><option value="square">Square</option><option value="dots">Dots</option><option value="rounded">Rounded</option><option value="classy">Classy</option><option value="classy-rounded">Classy rounded</option><option value="extra-rounded">Extra rounded</option></select></label>
              <label className="qr-setting"><span>Error correction</span><select value={correction} onChange={(event) => setCorrection(event.target.value)}><option value="L">L · 7%</option><option value="M">M · 15%</option><option value="Q">Q · 25%</option><option value="H">H · 30%</option></select></label>
              <label className="qr-setting"><span>Dimensions · {size}px</span><input type="range" min="180" max="600" step="20" value={size} onChange={(event) => setSize(Number(event.target.value))} /></label>
              <label className="qr-setting"><span>Frame</span><select value={frame} onChange={(event) => setFrame(event.target.value as FrameStyle)}><option value="none">None</option><option value="border">Fine border</option><option value="captioned">Bold frame</option></select></label>
              <label className="qr-field qr-field-wide"><span>Caption (optional)</span><input maxLength={60} value={caption} onChange={(event) => setCaption(event.target.value)} placeholder="Scan me" /></label>
              <label className="qr-field qr-field-wide"><span>Center logo (optional)</span><input type="file" accept="image/png,image/jpeg,image/webp" onChange={(event: ChangeEvent<HTMLInputElement>) => void chooseLogo(event.target.files?.[0])} /></label>
              {logo && <label className="qr-setting qr-field-wide"><span>Logo size · {Math.round(logoSize * 100)}%</span><input type="range" min="0.12" max="0.3" step="0.01" value={logoSize} onChange={(event) => setLogoSize(Number(event.target.value))} /></label>}
            </div>
          </div>
        </div>

        <div className="qr-output">
          <div className={`qr-preview-shell frame-${frame}`} style={{ backgroundColor: background, color: foreground }}>
            <div ref={previewRef} className="qr-preview" aria-label="Live QR code preview" />
            {caption.trim() && <p className="qr-caption">{caption}</p>}
          </div>
          {!qrData && <p className="qr-empty">Complete the fields to see a live preview.</p>}
          {payloadTooLarge && <p className="notice notice-error" role="alert">Content exceeds the 1,200-byte reliability limit. Shorten it or simplify the data.</p>}
          <div className="qr-downloads"><button type="button" className="button button-light" onClick={() => void download("png")}>PNG</button><button type="button" className="button button-outline" onClick={() => void download("svg")}>SVG</button><button type="button" className="button button-quiet" onClick={() => void download("jpeg")}>JPG</button></div>
          {notice && <p className="notice notice-info" role="status" aria-live="polite">{notice}</p>}
          <p className="qr-hint">High contrast and Q/H correction are recommended when adding a logo. Scan your download before distributing it.</p>
        </div>
      </div> : <div className="scanner-layout">
        <div className="scanner-panel">
          <div className="scanner-toolbar"><div><p className="eyebrow">LIVE SCANNER</p><h3>Use your camera</h3></div>{cameras.length > 1 && <label className="qr-setting"><span>Camera</span><select value={cameraId} onChange={(event) => { const selected = event.target.value; setCameraId(selected); if (cameraRunning) { stopCamera(); window.setTimeout(() => void startCamera(selected), 0); } }}>{cameras.map((camera) => <option value={camera.deviceId} key={camera.deviceId}>{camera.label || "Camera"}</option>)}</select></label>}</div>
          <video ref={videoRef} className="scanner-video" muted playsInline aria-label="Camera QR scanner preview" />
          <div className="tool-actions"><button type="button" className="button button-light" onClick={() => void startCamera()} disabled={cameraRunning}>Start camera</button><button type="button" className="button button-outline" onClick={stopCamera} disabled={!cameraRunning}>Stop scanner</button><button type="button" className="button button-quiet" onClick={() => fileInput.current?.click()}>Upload QR image</button><input ref={fileInput} hidden type="file" accept="image/png,image/jpeg,image/webp" onChange={(event: ChangeEvent<HTMLInputElement>) => void decodeImage(event.target.files?.[0])} /></div>
          {scannerError && <p className="notice notice-error" role="alert">{scannerError}</p>}
        </div>
        <div className="scan-result">
          <p className="eyebrow">DETECTED CONTENT</p>
          {scanText ? <><textarea className="tool-textarea result-json" rows={8} readOnly aria-label="Decoded QR content" value={scanText} />{isHttpUrl(scanText) && getUrlWarning(scanText) && <p className="notice notice-error" role="status">{getUrlWarning(scanText)}</p>}<div className="tool-actions"><button type="button" className="button button-outline" onClick={() => void copyScan()}>Copy content</button>{isHttpUrl(scanText) && <a className="button button-quiet" href={scanText} target="_blank" rel="noopener noreferrer">Open URL ↗</a>}</div>
            {secretPackage && <div className="secret-unlock"><p className="eyebrow">PASSWORD-PROTECTED QR</p><label className="field-title" htmlFor="scan-secret-password">Message password</label><input id="scan-secret-password" type="password" autoComplete="current-password" value={scanPassword} onChange={(event) => setScanPassword(event.target.value)} placeholder="Ask the sender for the password" /><button type="button" className="button button-light" onClick={() => void decryptSecret()}>Decrypt QR content</button>{revealedSecret && <><label className="field-title" htmlFor="revealed-secret">Recovered content</label><textarea id="revealed-secret" className="tool-textarea" rows={5} readOnly value={revealedSecret} /></>}</div>}
          </> : <p className="qr-empty">A detected QR code will appear here. External links are never opened automatically.</p>}
        </div>
      </div>}
      <p className="privacy-note"><b>Processed on this device</b><span>QR content, passwords, logo images, and camera frames stay in this browser. Passwords for protected QR codes must be shared separately; scanned URLs require an explicit click to open.</span></p>
    </section>
  </ToolLayout>;
}

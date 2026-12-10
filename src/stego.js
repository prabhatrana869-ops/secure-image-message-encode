export const MAGIC = new Uint8Array([0x53, 0x54, 0x47, 0x53, 0x48, 0x49, 0x45, 0x4c]); // STGSHIEL
// Version 2 adds a CRC-32 checksum for early detection of damaged payload bits.
// The decoder continues to read version 1 images for backward compatibility.
export const VERSION = 2;
export const HEADER_SIZE = 18;
export const ENCRYPTED_HEADER_SIZE = 46;
const V1_HEADER_SIZE = 14;
const V1_ENCRYPTED_HEADER_SIZE = 42;
const FLAG_ENCRYPTED = 1;
const PBKDF2_ITERATIONS = 310000;
const MAX_PASSWORD_BYTES = 1024;
const MIN_PASSWORD_BYTES = 12;

/** Return Web Crypto only in a secure context (localhost is browser-trusted). */
export function getWebCrypto(cryptoImpl = globalThis.crypto, isSecureContext = globalThis.isSecureContext) {
  if (isSecureContext === false) {
    throw new Error("Password protection requires a secure context. Open this app over HTTPS (or localhost); LAN HTTP addresses are not supported.");
  }
  if (!cryptoImpl || typeof cryptoImpl.getRandomValues !== "function" || !cryptoImpl.subtle ||
      typeof cryptoImpl.subtle.importKey !== "function" || typeof cryptoImpl.subtle.deriveKey !== "function") {
    throw new Error("Password protection is unavailable in this browser. Use an up-to-date Android Chrome or iOS Safari browser over HTTPS.");
  }
  return cryptoImpl;
}

export function validateImageFile(file) {
  const maxBytes = 25 * 1024 * 1024;
  const allowed = new Set(["image/png", "image/jpeg", "image/webp"]);
  const extension = file?.name?.split(".").pop()?.toLowerCase();
  if (!file || !(allowed.has(file.type) || ((!file.type || file.type === "application/octet-stream") && ["png", "jpg", "jpeg", "webp"].includes(extension)))) {
    throw new Error("Choose a valid image: PNG, JPG, or WebP.");
  }
  if (file.size === 0) throw new Error("The selected image file is empty.");
  if (file.size > maxBytes) throw new Error("Images must be 25 MB or smaller.");
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export async function encodeContainer(message, { password = "", cryptoImpl = globalThis.crypto } = {}) {
  const plain = new TextEncoder().encode(message);
  const encrypted = password.length > 0;
  let salt = new Uint8Array(0), nonce = new Uint8Array(0), payload = plain;
  if (encrypted) {
    cryptoImpl = getWebCrypto(cryptoImpl);
    const passwordBytes = new TextEncoder().encode(password);
    if (passwordBytes.length < MIN_PASSWORD_BYTES) throw new Error("Use a password at least 12 UTF-8 bytes long. A longer unique passphrase is safer against offline guessing.");
    if (passwordBytes.length > MAX_PASSWORD_BYTES) throw new Error("Passwords must be no more than 1,024 UTF-8 bytes.");
    salt = cryptoImpl.getRandomValues(new Uint8Array(16));
    nonce = cryptoImpl.getRandomValues(new Uint8Array(12));
    const material = await cryptoImpl.subtle.importKey("raw", passwordBytes, { name: "PBKDF2" }, false, ["deriveKey"]);
    const key = await cryptoImpl.subtle.deriveKey({ name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    payload = new Uint8Array(await cryptoImpl.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plain));
  }
  if (payload.length > 0xffffffff) throw new Error("Message is too large.");
  const header = new Uint8Array(encrypted ? ENCRYPTED_HEADER_SIZE : HEADER_SIZE);
  header.set(MAGIC, 0); header[8] = VERSION; header[9] = encrypted ? FLAG_ENCRYPTED : 0;
  new DataView(header.buffer).setUint32(10, payload.length, false);
  new DataView(header.buffer).setUint32(14, crc32(payload), false);
  if (encrypted) { header.set(salt, 18); header.set(nonce, 34); }
  return concat(header, payload);
}

export function embedBits(rgb, container) {
  if (container.length * 8 > rgb.length) throw new Error("This image is too small for the message. Choose a larger image or a shorter message.");
  const out = new Uint8ClampedArray(rgb);
  for (let bit = 0; bit < container.length * 8; bit++) {
    const byte = container[bit >> 3];
    out[bit] = (out[bit] & 0xfe) | ((byte >> (7 - (bit & 7))) & 1);
  }
  return out;
}

function readBytes(rgb, byteLength) {
  if (byteLength * 8 > rgb.length) throw new Error("The image is truncated or does not contain a complete StegoShield message.");
  const bytes = new Uint8Array(byteLength);
  for (let bit = 0; bit < byteLength * 8; bit++) bytes[bit >> 3] |= (rgb[bit] & 1) << (7 - (bit & 7));
  return bytes;
}

export function extractContainer(rgb) {
  const prefix = readBytes(rgb, V1_HEADER_SIZE);
  if (!MAGIC.every((value, i) => prefix[i] === value)) throw new Error("No StegoShield information was found in this image.");
  const version = prefix[8];
  if (version !== 1 && version !== VERSION) throw new Error(`Unsupported StegoShield format version: ${version}.`);
  if (prefix[9] & ~FLAG_ENCRYPTED) throw new Error("This image uses unsupported StegoShield options.");
  const encrypted = (prefix[9] & FLAG_ENCRYPTED) !== 0;
  const length = new DataView(prefix.buffer).getUint32(10, false);
  const headerSize = version === 1
    ? (encrypted ? V1_ENCRYPTED_HEADER_SIZE : V1_HEADER_SIZE)
    : (encrypted ? ENCRYPTED_HEADER_SIZE : HEADER_SIZE);
  const complete = readBytes(rgb, headerSize + length);
  const payload = complete.slice(headerSize);
  const v2Prefix = version === 2 ? readBytes(rgb, HEADER_SIZE) : null;
  const checksum = version === 2 ? new DataView(v2Prefix.buffer).getUint32(14, false) : null;
  if (checksum !== null && crc32(payload) !== checksum) throw new Error("The hidden information is damaged or corrupted. Try the original PNG image.");
  const saltOffset = version === 1 ? 14 : 18;
  const nonceOffset = saltOffset + 16;
  return { version, encrypted, payload, checksum, salt: encrypted ? complete.slice(saltOffset, nonceOffset) : null, nonce: encrypted ? complete.slice(nonceOffset, nonceOffset + 12) : null };
}

export async function decodeContainer(container, password = "", cryptoImpl = globalThis.crypto) {
  let plain = container.payload;
  if (container.encrypted) {
    if (!password) throw new Error("Enter the password used to protect this message.");
    if (new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES) throw new Error("Passwords must be no more than 1,024 UTF-8 bytes.");
    cryptoImpl = getWebCrypto(cryptoImpl);
    try {
      const material = await cryptoImpl.subtle.importKey("raw", new TextEncoder().encode(password), { name: "PBKDF2" }, false, ["deriveKey"]);
      const key = await cryptoImpl.subtle.deriveKey({ name: "PBKDF2", salt: container.salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, material, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
      plain = new Uint8Array(await cryptoImpl.subtle.decrypt({ name: "AES-GCM", iv: container.nonce }, key, container.payload));
    } catch { throw new Error("The password is incorrect or the hidden information was damaged."); }
  }
  try { return new TextDecoder("utf-8", { fatal: true }).decode(plain); }
  catch { throw new Error("The hidden information is not valid UTF-8 text."); }
}

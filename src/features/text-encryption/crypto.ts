export const MAX_PLAINTEXT_BYTES = 1_000_000;
export const MAX_ENCRYPTED_JSON_BYTES = 2_000_000;
export const MAX_PASSWORD_BYTES = 1_024;
export const MIN_PASSWORD_BYTES = 12;
export const PBKDF2_ITERATIONS = 310_000;
export const ENCRYPTED_TEXT_FORMAT = "pixel-secret-encrypted-text";

export type EncryptedText = {
  format: typeof ENCRYPTED_TEXT_FORMAT;
  version: 1;
  algorithm: "AES-256-GCM";
  kdf: "PBKDF2-SHA-256";
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
};

function webCrypto(cryptoImpl: Crypto = globalThis.crypto): Crypto {
  if (!globalThis.isSecureContext && globalThis.location?.hostname !== "localhost" && globalThis.location?.hostname !== "127.0.0.1") {
    throw new Error("Web Crypto requires a secure context. Open this site over HTTPS or localhost.");
  }
  if (!cryptoImpl?.subtle || !cryptoImpl.getRandomValues) {
    throw new Error("Web Crypto is unavailable in this browser. Use a current browser over HTTPS.");
  }
  return cryptoImpl;
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function fromBase64(value: unknown, label: string): Uint8Array {
  const maxLength = label === "salt" ? 24 : label === "IV" ? 16 : Math.ceil((MAX_PLAINTEXT_BYTES + 16) / 3) * 4;
  if (typeof value !== "string" || !value || value.length > maxLength || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error(`Invalid encrypted format: ${label} must be valid Base64.`);
  }
  try {
    return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  } catch {
    throw new Error(`Invalid encrypted format: ${label} must be valid Base64.`);
  }
}

function validateEnvelope(value: unknown): EncryptedText {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid encrypted format: expected a JSON object.");
  }
  const envelope = value as Partial<EncryptedText>;
  if (envelope.version !== 1) throw new Error(`Unsupported encrypted format version: ${String(envelope.version)}.`);
  if (envelope.format !== ENCRYPTED_TEXT_FORMAT || envelope.algorithm !== "AES-256-GCM" || envelope.kdf !== "PBKDF2-SHA-256" || envelope.iterations !== PBKDF2_ITERATIONS) {
    throw new Error("Invalid encrypted format: unsupported algorithm or key derivation settings.");
  }
  const salt = fromBase64(envelope.salt, "salt");
  const iv = fromBase64(envelope.iv, "IV");
  const ciphertext = fromBase64(envelope.ciphertext, "ciphertext");
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16 || ciphertext.length > MAX_PLAINTEXT_BYTES + 16) {
    throw new Error("Invalid encrypted format: metadata or ciphertext length is invalid.");
  }
  return envelope as EncryptedText;
}

async function deriveKey(password: string, salt: Uint8Array, cryptoImpl: Crypto, usage: KeyUsage[]): Promise<CryptoKey> {
  const passwordBytes = new TextEncoder().encode(password);
  if (passwordBytes.length > MAX_PASSWORD_BYTES) throw new Error("Passwords must be no more than 1,024 UTF-8 bytes.");
  const material = await cryptoImpl.subtle.importKey("raw", passwordBytes, "PBKDF2", false, ["deriveKey"]);
  return cryptoImpl.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    usage,
  );
}

export async function encryptText(plaintext: string, password: string, cryptoImpl?: Crypto): Promise<EncryptedText> {
  const cryptoApi = webCrypto(cryptoImpl ?? globalThis.crypto);
  if (!password) throw new Error("Enter a password before encrypting.");
  if (new TextEncoder().encode(password).length < MIN_PASSWORD_BYTES) throw new Error("Use a password at least 12 UTF-8 bytes long. A longer unique passphrase is safer against offline guessing.");
  const plainBytes = new TextEncoder().encode(plaintext);
  if (plainBytes.length === 0) throw new Error("Enter some text before encrypting.");
  if (plainBytes.length > MAX_PLAINTEXT_BYTES) throw new Error("Text is too large. The limit is 1 MB of UTF-8 data.");

  const salt = cryptoApi.getRandomValues(new Uint8Array(16));
  const iv = cryptoApi.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, cryptoApi, ["encrypt"]);
  const ciphertext = new Uint8Array(await cryptoApi.subtle.encrypt({ name: "AES-GCM", iv }, key, plainBytes));
  return {
    format: ENCRYPTED_TEXT_FORMAT,
    version: 1,
    algorithm: "AES-256-GCM",
    kdf: "PBKDF2-SHA-256",
    iterations: PBKDF2_ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
  };
}

export async function decryptText(input: unknown, password: string, cryptoImpl?: Crypto): Promise<string> {
  const envelope = validateEnvelope(input);
  if (!password) throw new Error("Enter the password used to encrypt this message.");
  const cryptoApi = webCrypto(cryptoImpl ?? globalThis.crypto);
  const salt = fromBase64(envelope.salt, "salt");
  const iv = fromBase64(envelope.iv, "IV");
  const ciphertext = fromBase64(envelope.ciphertext, "ciphertext");
  const key = await deriveKey(password, salt, cryptoApi, ["decrypt"]);
  try {
    const plaintext = await cryptoApi.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
  } catch {
    throw new Error("Wrong password or corrupted ciphertext. AES-GCM authentication failed.");
  }
}

export function generatePassword(cryptoImpl: Crypto = globalThis.crypto): string {
  const cryptoApi = webCrypto(cryptoImpl);
  return [...cryptoApi.getRandomValues(new Uint8Array(24))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function parseEncryptedText(json: string): EncryptedText {
  if (json.length > MAX_ENCRYPTED_JSON_BYTES || new TextEncoder().encode(json).length > MAX_ENCRYPTED_JSON_BYTES) {
    throw new Error("Encrypted JSON must be no larger than 2 MB.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error("Invalid encrypted format: the input is not valid JSON.");
  }
  return validateEnvelope(parsed);
}

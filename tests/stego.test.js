import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { encodeContainer, embedBits, extractContainer, decodeContainer, validateImageFile, getWebCrypto } from "../src/stego.js";
import { decodePngRgb } from "../src/png.js";

function pixelsFor(bytes) { return new Uint8ClampedArray(bytes.length * 8); }
function roundTrip(container) { return extractContainer(embedBits(new Uint8ClampedArray(container.length * 8), container)); }
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) { crc ^= byte; for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0); }
  return (crc ^ 0xffffffff) >>> 0;
}
function pngChunk(name, data) {
  const type = Buffer.from(name), body = Buffer.concat([type, Buffer.from(data)]), out = Buffer.alloc(data.length + 12);
  out.writeUInt32BE(data.length, 0); body.copy(out, 4); out.writeUInt32BE(crc32(body), out.length - 4); return out;
}
function makePng(rgb) {
  const { deflateSync } = awaitImportZlib;
  const pixels = Buffer.alloc(Math.ceil(rgb.length / 3) * 4);
  for (let s = 0, d = 0; s < rgb.length; s += 3) { pixels[d++] = rgb[s]; pixels[d++] = rgb[s + 1]; pixels[d++] = rgb[s + 2]; pixels[d++] = 255; }
  const width = Math.ceil(rgb.length / 3), scanline = Buffer.concat([Buffer.from([0]), pixels]);
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(1, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]), pngChunk("IHDR", ihdr), pngChunk("IDAT", deflateSync(scanline)), pngChunk("IEND", Buffer.alloc(0))]);
}
import * as awaitImportZlib from "node:zlib";
function readPngRgb(png) {
  const { inflateSync } = awaitImportZlib;
  let pos = 8, width, idat = [], types = [];
  while (pos < png.length) { const size = png.readUInt32BE(pos), type = png.toString("ascii", pos + 4, pos + 8), data = png.subarray(pos + 8, pos + 8 + size); pos += size + 12;
    types.push(type); if (type === "IHDR") width = data.readUInt32BE(0);
    if (type === "IDAT") idat.push(data);
    if (type === "IEND") break;
  }
  if (!idat.length) throw new Error(`PNG has no IDAT chunk (width ${width}, bytes ${png.length}, chunks ${types.join("|")}).`);
  const compressed = Buffer.concat(idat);
  const raw = inflateSync(compressed), rgb = new Uint8Array(width * 3);
  for (let pixel = 0; pixel < width; pixel++) { rgb[pixel * 3] = raw[1 + pixel * 4]; rgb[pixel * 3 + 1] = raw[2 + pixel * 4]; rgb[pixel * 3 + 2] = raw[3 + pixel * 4]; }
  return rgb;
}

test("plain message survives an independent pixel encode/decode transfer", async () => {
  const original = "Hello from a different device 🌱";
  const pngBytes = await encodeContainer(original);
  const downloadedPng = makePng(embedBits(pixelsFor(pngBytes), pngBytes));
  const independentlyOpenedImage = await decodePngRgb(new Blob([downloadedPng], { type: "image/png" }));
  const freshReceiver = extractContainer(independentlyOpenedImage);
  assert.equal(await decodeContainer(freshReceiver), original);
});

test("UTF-8 text preserves spaces, digits, symbols, and emoji in a PNG transfer", async () => {
  const original = ["hello there", " ", "2026", " !@#$% ", String.fromCodePoint(0x1f642, 0x1f680)].join("");
  const container = await encodeContainer(original);
  const png = makePng(embedBits(pixelsFor(container), container));
  const receiverPixels = await decodePngRgb(new Blob([png], { type: "image/png" }));
  assert.equal(await decodeContainer(extractContainer(receiverPixels)), original);
});

test("encrypted message round trips and wrong password is rejected", async () => {
  const packed = await encodeContainer("private note", { password: "correct horse battery", cryptoImpl: webcrypto });
  const extracted = roundTrip(packed);
  assert.equal(extracted.encrypted, true);
  assert.equal(await decodeContainer(extracted, "correct horse battery", webcrypto), "private note");
  await assert.rejects(decodeContainer(extracted, "wrong", webcrypto), /password is incorrect|damaged/);
  await assert.rejects(decodeContainer(extracted, "a".repeat(1025), webcrypto), /1,024 UTF-8 bytes/);
  await assert.rejects(encodeContainer("private", { password: "a".repeat(1025), cryptoImpl: webcrypto }), /1,024 UTF-8 bytes/);
});

test("new steganography encryption rejects passwords vulnerable to trivial guessing", async () => {
  await assert.rejects(encodeContainer("private", { password: "password", cryptoImpl: webcrypto }), /at least 12 UTF-8 bytes/);
});

test("Web Crypto capability failures explain secure-context and unsupported-browser requirements", async () => {
  assert.throws(() => getWebCrypto(webcrypto, false), /secure context.*HTTPS/i);
  assert.throws(() => getWebCrypto({}, true), /unavailable in this browser/i);
  await assert.rejects(encodeContainer("private", { password: "secret", cryptoImpl: {} }), /unavailable in this browser/i);
});

test("version 1 images remain readable after the format update", async () => {
  const message = new TextEncoder().encode("older StegoShield image");
  const legacy = new Uint8Array(14 + message.length);
  legacy.set([0x53,0x54,0x47,0x53,0x48,0x49,0x45,0x4c,1,0]);
  new DataView(legacy.buffer).setUint32(10, message.length, false);
  legacy.set(message, 14);
  const extracted = extractContainer(embedBits(pixelsFor(legacy), legacy));
  assert.equal(extracted.version, 1);
  assert.equal(await decodeContainer(extracted), "older StegoShield image");
});

test("corrupted header, truncated payload, and insufficient carrier are rejected", async () => {
  const packed = await encodeContainer("short");
  const altered = packed.slice(); altered[0] ^= 1;
  assert.throws(() => extractContainer(embedBits(pixelsFor(altered), altered)), /No StegoShield/);
  const truncated = packed.slice(0, -1);
  assert.throws(() => extractContainer(embedBits(pixelsFor(truncated), truncated)), /truncated/);
  assert.throws(() => embedBits(new Uint8ClampedArray(2), packed), /too small/);
});

test("version 2 checksum detects changed payload bits", async () => {
  const packed = await encodeContainer("payload integrity check");
  const altered = packed.slice(); altered[packed.length - 1] ^= 1;
  assert.throws(() => extractContainer(embedBits(pixelsFor(altered), altered)), /damaged or corrupted/);
});

test("invalid container data and invalid image input are not mistaken for messages", async () => {
  assert.throws(() => validateImageFile({ type: "text/plain", size: 8 }), /valid image/);
  assert.throws(() => validateImageFile({ type: "image/png", size: 0 }), /empty/);
  assert.throws(() => validateImageFile({ type: "image/png", size: 25 * 1024 * 1024 + 1 }), /25 MB/);
  assert.throws(() => extractContainer(new Uint8ClampedArray(4)), /truncated/);
  const packed = await encodeContainer("good");
  const damaged = packed.slice(); damaged[8] = 99;
  assert.throws(() => extractContainer(embedBits(pixelsFor(damaged), damaged)), /Unsupported StegoShield format/);
});

test("PNG decoder rejects oversized files and pixel dimensions before inflate", async () => {
  await assert.rejects(decodePngRgb({ size: 25 * 1024 * 1024 + 1 }), /25 MB/);
  const header = Buffer.alloc(13);
  header.writeUInt32BE(5000, 0);
  header.writeUInt32BE(5000, 4);
  header[8] = 8;
  header[9] = 6;
  const png = Buffer.concat([
    Buffer.from([137,80,78,71,13,10,26,10]),
    pngChunk("IHDR", header),
    pngChunk("IDAT", Buffer.from([0])),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
  await assert.rejects(decodePngRgb(new Blob([png], { type: "image/png" })), /16 megapixels/);
});

test("PNG decoder stops inflated data that exceeds declared image dimensions", async () => {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(1, 0);
  header.writeUInt32BE(1, 4);
  header[8] = 8;
  header[9] = 6;
  const bomb = Buffer.alloc(1024 * 1024, 0);
  const png = Buffer.concat([
    Buffer.from([137,80,78,71,13,10,26,10]),
    pngChunk("IHDR", header),
    pngChunk("IDAT", awaitImportZlib.deflateSync(bomb)),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
  assert.ok(png.length < 2_000);
  await assert.rejects(decodePngRgb(new Blob([png], { type: "image/png" })), /exceeds the dimensions declared/);
});

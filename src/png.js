const PNG_SIGNATURE = [137, 80, 78, 71, 13, 10, 26, 10];
const MAX_PNG_BYTES = 25 * 1024 * 1024;
const MAX_PNG_PIXELS = 16_000_000;

function paeth(a, b, c) {
  const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

async function inflate(data, maxOutputBytes) {
  if (typeof DecompressionStream !== "function") throw new Error("This browser cannot read PNG data directly. Update to a recent browser and try again.");
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate"));
  const reader = stream.getReader();
  const chunks = [];
  let outputBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      outputBytes += value.byteLength;
      if (outputBytes > maxOutputBytes) {
        await reader.cancel();
        throw new Error("The PNG pixel data exceeds the dimensions declared in its header.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const output = new Uint8Array(outputBytes);
  let offset = 0;
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length; }
  return output;
}

// Read PNG samples directly instead of passing through color-managed canvas pixels.
export async function decodePngRgb(file) {
  if (file.size > MAX_PNG_BYTES) throw new Error("PNG images must be 25 MB or smaller.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length < 33 || !PNG_SIGNATURE.every((value, index) => bytes[index] === value)) throw new Error("This file is not a valid PNG image.");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 8, width = 0, height = 0, bitDepth = 0, colorType = 0, interlace = 0;
  const compressed = [];
  while (offset + 12 <= bytes.length) {
    const length = view.getUint32(offset, false), dataStart = offset + 8, end = dataStart + length;
    if (end + 4 > bytes.length) throw new Error("The PNG image is truncated or damaged.");
    const type = String.fromCharCode(...bytes.subarray(offset + 4, offset + 8));
    if (type === "IHDR") {
      if (length !== 13) throw new Error("The PNG header is invalid.");
      width = view.getUint32(dataStart, false); height = view.getUint32(dataStart + 4, false);
      bitDepth = bytes[dataStart + 8]; colorType = bytes[dataStart + 9]; interlace = bytes[dataStart + 12];
    } else if (type === "IDAT") compressed.push(bytes.slice(dataStart, end));
    else if (type === "IEND") break;
    offset = end + 4;
  }
  if (!width || !height || !compressed.length) throw new Error("The PNG image is incomplete.");
  if (!Number.isSafeInteger(width * height) || width * height > MAX_PNG_PIXELS) throw new Error("This PNG is too large to decode safely in this browser (maximum 16 megapixels).");
  if (bitDepth !== 8 || (colorType !== 2 && colorType !== 6) || interlace !== 0) throw new Error("This PNG uses an unsupported pixel format. Select the PNG downloaded directly from StegoShield.");
  const channels = colorType === 6 ? 4 : 3, rowBytes = width * channels;
  if (!Number.isSafeInteger(rowBytes * height) || rowBytes * height > 0x7fffffff) throw new Error("This PNG is too large to decode in this browser.");
  const compressedSize = compressed.reduce((sum, part) => sum + part.length, 0), compressedBytes = new Uint8Array(compressedSize);
  let cursor = 0;
  for (const part of compressed) { compressedBytes.set(part, cursor); cursor += part.length; }
  const expectedLength = (rowBytes + 1) * height;
  const raw = await inflate(compressedBytes, expectedLength);
  if (raw.length !== expectedLength) throw new Error("The PNG pixel data is truncated or damaged.");
  const pixels = new Uint8Array(rowBytes * height);
  let input = 0;
  for (let y = 0; y < height; y++) {
    const filter = raw[input++], rowStart = y * rowBytes, previousStart = rowStart - rowBytes;
    if (filter > 4) throw new Error("The PNG uses an invalid pixel filter.");
    for (let x = 0; x < rowBytes; x++) {
      const left = x >= channels ? pixels[rowStart + x - channels] : 0;
      const above = y > 0 ? pixels[previousStart + x] : 0;
      const upperLeft = y > 0 && x >= channels ? pixels[previousStart + x - channels] : 0;
      let predictor = 0;
      if (filter === 1) predictor = left;
      else if (filter === 2) predictor = above;
      else if (filter === 3) predictor = Math.floor((left + above) / 2);
      else if (filter === 4) predictor = paeth(left, above, upperLeft);
      pixels[rowStart + x] = (raw[input++] + predictor) & 0xff;
    }
  }
  const rgb = new Uint8Array(width * height * 3);
  if (channels === 3) { rgb.set(pixels); return rgb; }
  for (let source = 0, target = 0; source < pixels.length; source += 4) {
    rgb[target++] = pixels[source]; rgb[target++] = pixels[source + 1]; rgb[target++] = pixels[source + 2];
  }
  return rgb;
}

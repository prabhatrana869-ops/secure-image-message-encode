const PNG = [137, 80, 78, 71, 13, 10, 26, 10];
const MAX_HEADER_BYTES = 1024 * 1024;

function ascii(bytes, offset, length) {
  return String.fromCharCode(...bytes.subarray(offset, offset + length));
}

function jpegDimensions(bytes) {
  if (bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  let offset = 2;
  while (offset + 4 <= bytes.length) {
    while (bytes[offset] === 0xff) offset++;
    const marker = bytes[offset++];
    if (marker === 0xd9 || marker === 0xda) break;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    const length = (bytes[offset] << 8) | bytes[offset + 1];
    if (length < 2 || offset + length > bytes.length) break;
    if ([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf].includes(marker)) {
      return { height: (bytes[offset + 3] << 8) | bytes[offset + 4], width: (bytes[offset + 5] << 8) | bytes[offset + 6] };
    }
    offset += length;
  }
  throw new Error("Image dimensions could not be checked safely. Try a standard PNG, JPG, or WebP file.");
}

function webpDimensions(bytes) {
  if (ascii(bytes, 0, 4) !== "RIFF" || ascii(bytes, 8, 4) !== "WEBP") return null;
  let offset = 12;
  while (offset + 8 <= bytes.length) {
    const kind = ascii(bytes, offset, 4);
    const size = new DataView(bytes.buffer, bytes.byteOffset + offset + 4, 4).getUint32(0, true);
    const data = offset + 8;
    if (data + size > bytes.length) break;
    if (kind === "VP8X" && size >= 10) {
      const width = 1 + bytes[data + 4] + (bytes[data + 5] << 8) + (bytes[data + 6] << 16);
      const height = 1 + bytes[data + 7] + (bytes[data + 8] << 8) + (bytes[data + 9] << 16);
      return { width, height };
    }
    if (kind === "VP8 " && size >= 10 && bytes[data + 3] === 0x9d && bytes[data + 4] === 0x01 && bytes[data + 5] === 0x2a) {
      return { width: ((bytes[data + 7] << 8) | bytes[data + 6]) & 0x3fff, height: ((bytes[data + 9] << 8) | bytes[data + 8]) & 0x3fff };
    }
    if (kind === "VP8L" && size >= 5 && bytes[data] === 0x2f) {
      return { width: 1 + bytes[data + 1] + ((bytes[data + 2] & 0x3f) << 8), height: 1 + (bytes[data + 2] >> 6) + (bytes[data + 3] << 2) + ((bytes[data + 4] & 0x0f) << 10) };
    }
    offset = data + size + (size & 1);
  }
  throw new Error("Image dimensions could not be checked safely. Try a standard PNG, JPG, or WebP file.");
}

function getDimensions(bytes) {
  if (PNG.every((value, index) => bytes[index] === value)) {
    if (bytes.length < 24) throw new Error("The PNG image header is incomplete.");
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return { width: view.getUint32(16, false), height: view.getUint32(20, false) };
  }
  return jpegDimensions(bytes) ?? webpDimensions(bytes);
}

export async function validateImageDimensions(file, maxPixels = 16_000_000) {
  const bytes = new Uint8Array(await file.slice(0, MAX_HEADER_BYTES).arrayBuffer());
  const dimensions = getDimensions(bytes);
  if (!dimensions) throw new Error("Choose a valid PNG, JPG, or WebP image.");
  const { width, height } = dimensions;
  if (!width || !height || width > Math.floor(maxPixels / height)) {
    throw new Error(`Images are limited to ${Math.floor(maxPixels / 1_000_000)} megapixels to protect browser memory.`);
  }
  return dimensions;
}

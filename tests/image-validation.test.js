import test from "node:test";
import assert from "node:assert/strict";
import { validateImageDimensions } from "../src/image-validation.js";

function pngHeader(width, height) {
  const bytes = Buffer.alloc(24);
  bytes.set([137, 80, 78, 71, 13, 10, 26, 10]);
  bytes.writeUInt32BE(width, 16);
  bytes.writeUInt32BE(height, 20);
  return bytes;
}

test("image dimensions are checked from PNG, JPEG, and WebP headers before decoding", async () => {
  const jpeg = Buffer.alloc(23);
  jpeg.set([0xff, 0xd8, 0xff, 0xc0]);
  jpeg.writeUInt16BE(17, 4);
  jpeg[6] = 8;
  jpeg.writeUInt16BE(64, 7);
  jpeg.writeUInt16BE(48, 9);
  const webp = Buffer.alloc(30);
  webp.write("RIFF", 0, "ascii");
  webp.write("WEBP", 8, "ascii");
  webp.write("VP8X", 12, "ascii");
  webp.writeUInt32LE(10, 16);
  webp.writeUIntLE(31, 24, 3);
  webp.writeUIntLE(23, 27, 3);

  assert.deepEqual(await validateImageDimensions(new Blob([pngHeader(32, 24)])), { width: 32, height: 24 });
  assert.deepEqual(await validateImageDimensions(new Blob([jpeg])), { width: 48, height: 64 });
  assert.deepEqual(await validateImageDimensions(new Blob([webp])), { width: 32, height: 24 });
});

test("oversized raster dimensions and unrecognized image headers are rejected before browser decode", async () => {
  await assert.rejects(validateImageDimensions(new Blob([pngHeader(5000, 5000)])), /16 megapixels/);
  await assert.rejects(validateImageDimensions(new Blob([Buffer.alloc(64)])), /valid PNG, JPG, or WebP/);
  const malformedJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xc0, 0xff, 0xff]);
  await assert.rejects(validateImageDimensions(new Blob([malformedJpeg])), /dimensions could not be checked safely/);
});

# StegoShield

StegoShield is a static, browser-only image steganography app. Open `index.html` through any static web host (or a local HTTP server), choose **Hide information**, and download the generated PNG. A receiver can open that PNG on another device in **Reveal information**. No account or backend is used, and message content and passwords stay in the browser.

Both sender and receiver accept drag-and-drop as well as file browsing. The receiver picker accepts browser-supported image formats; the unmodified StegoShield PNG is the reliable format. Other formats are decoded as a best effort, but lossy conversion can remove LSB data.

## Binary format

Pixels are traversed row-major; for each pixel, the least significant bit of red, green, then blue carries one data bit. Alpha is skipped. Bits are written most significant bit first. The PNG preserves these channel values without loss.

For PNG files, the receiver reads scanlines directly from uploaded file bytes and reverses PNG filters before extracting RGB bits. It avoids canvas color conversion, which can alter least-significant bits. Other image formats use the browser's image decoder as a fallback.

| Offset | Length | Meaning |
| --- | ---: | --- |
| 0 | 8 | Magic bytes `STGSHIEL` |
| 8 | 1 | Format version (`2` when encoding; decoder also accepts legacy `1`) |
| 9 | 1 | Flags (`0` plain, bit 0 set for encryption) |
| 10 | 4 | Payload length in bytes, unsigned big-endian |
| 14 | 4 | CRC-32 of payload (version 2 only) |
| 18 | 16 | PBKDF2 salt (encrypted version 2 messages only) |
| 34 | 12 | AES-GCM nonce (encrypted version 2 messages only) |
| 18 or 46 | variable | UTF-8 message or AES-256-GCM ciphertext (includes 16-byte tag) |

Version 1 used 14-byte plain and 42-byte encrypted headers and remains readable. Version 2 checks the payload checksum before decoding; encrypted messages also use the AES-GCM authentication tag.

Encrypted messages derive an AES-256 key from the password with PBKDF2-HMAC-SHA-256 and 310,000 iterations. The random salt and nonce are stored in the image header. There is no server-side message storage.

## Test

Run `npm test` with Node.js 18 or later. Tests cover an independently serialized PNG handoff, encrypted and unencrypted messages, wrong passwords, damaged/truncated data, insufficient capacity, and invalid file types.

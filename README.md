# StegoShield

Pixel Secret is a browser-based privacy toolkit. The home page preserves the original image steganography workflows: encode a message into a PNG and decode it from the unchanged image. The separate `/text-encrypt` page encrypts and decrypts UTF-8 text. The `/qr-generator` page creates and scans QR codes, including password-protected Secret QR messages. No account or backend is used; content and passwords stay in the browser.

Run the app with `npm install` and `npm run dev`. Use HTTPS or localhost for Web Crypto and camera access. The development server supports direct navigation to both tool routes.

Text encryption uses AES-256-GCM with PBKDF2-SHA-256 (310,000 iterations), a random 16-byte salt, and a fresh 12-byte IV for each encryption. Its JSON envelope is versioned and includes the algorithm, KDF, salt, IV, iteration count, and ciphertext. Plaintext and passwords are not written to browser storage.

QR generation supports text, website, email, phone, Wi-Fi, vCard, WhatsApp, and Secret QR payloads. Any standard QR payload can optionally be password-protected before encoding; Secret QR payloads are always protected. Protected QR codes use the same authenticated encryption envelope as text encryption, and recipients need the password separately. Camera scanning requires a secure context and permission. URLs found in a QR remain closed until the user chooses to open them.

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

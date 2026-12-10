# Security Report

Audit date: 2026-12-11  
Application: Pixel Secret 2.0  
Deployment target: Vercel static frontend

## 1. Findings

| Severity | Finding | Status |
| --- | --- | --- |
| Medium | The project had no response security headers or Content Security Policy. | Vercel and local preview headers added; local behavior tested. Production headers remain unverified until deployed. |
| Medium | Image and encrypted-message parsing had insufficient resource bounds, allowing unusually large local inputs to consume browser memory or CPU. | File, pixel, ciphertext, JSON, and password limits added. Unit tests cover the principal bounds. |
| Low | Scanned HTTP, IP-address, local-host, credential-bearing, and punycode URLs had no risk warning. Opening was already a user action, not automatic. | Warnings added; destinations remain closed until explicitly opened. |
| Low | No `.gitignore` was present to exclude environment files, deployment metadata, dependencies, and build output. | Ignore rules added. |
| Informational | No app-owned `eval`, `new Function`, unsafe HTML insertion, browser storage, or app network/API calls were found in source. | No finding. User-provided text is rendered as form values/text, not HTML. |
| Informational | No API keys or credentials were found in the inspected project files. | No exposed credential found. The workspace has no `.git` metadata, so Git history and remote repository history could not be inspected. |
| Informational | `npm audit` reported no known dependency vulnerabilities. | Verified after final dependency changes. |

The app is frontend-only. It has no authentication, backend, database, or secret-bearing server configuration. Browser memory, clipboard contents, downloaded files, hosting/network metadata, and user-installed extensions remain outside the app's control.

## 2. Changes Implemented

- Added `vercel.json` with an SPA fallback, HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and a camera-only `Permissions-Policy`.
- Configured Vite preview to return the same response headers for local policy testing.
- CSP restricts scripts, connections, fonts, and frames to the same origin; blocks inline script attributes and objects; and allows only the local data/blob image and media sources required by the QR and camera tools. Inline style attributes remain allowed for dynamic QR color styling.
- Added `.gitignore` rules for `.env*`, `.vercel`, dependencies, build output, logs, and common private key files. `.env.example` is explicitly allowed.
- Limited image uploads to 25 MB and PNG decoding to 16 megapixels; QR image uploads to 10 MB and 16 megapixels; encrypted JSON to 2 MB; passwords to 1,024 UTF-8 bytes; and text to 1 MB of UTF-8 data.
- Restricted uploaded center logos and QR scan images to PNG, JPEG, and WebP. SVG logos are rejected.
- Added warnings for insecure or suspicious scanned URLs. Links still require a deliberate user click and use `rel="noopener noreferrer"`.
- Retained Web Crypto AES-256-GCM and PBKDF2-SHA-256 (310,000 iterations), with fresh random salt and IV per encryption and authenticated-decryption errors. No key is hardcoded or transmitted.
- Added focused regression tests in `tests/security.test.js` and resource-bound tests in `tests/stego.test.js`.

## 3. Tests Performed

- `npm audit`: passed, 0 vulnerabilities.
- `npm test`: passed, 12 tests, 0 failures.
- `npm run build`: passed. Vite reports a 526 kB minified QR-only chunk warning; the QR tool is route-lazy-loaded.
- TypeScript/editor diagnostics: no errors in the checked application and test files.
- Local Vite production preview (`http://localhost:4175/qr-generator`): returned CSP, HSTS, MIME-sniffing, frame, referrer, and permissions headers; direct SPA route returned HTTP 200.
- Browser check under the preview CSP: text encryption and decryption completed, wrong passwords were rejected, QR preview rendered, and export handlers reached success status for PNG, SVG, and JPEG. No browser console or page errors occurred during the text encryption check.
- Existing image steganography tests continue to pass, including encrypted round-trip, UTF-8/emoji, legacy format, and corruption cases.
- Mobile layout was checked at 390 px width; text and QR pages had no horizontal overflow.

Not verified: a live Vercel deployment, actual production HTTPS/HSTS behavior, Git history, physical camera permission/device selection, or reliable QR image upload using an independently generated/photo-captured fixture. The browser automation's screenshot fixture was clipped by its viewport and did not provide a valid scanner test image. QR export success messages were observed, but the automation did not capture the native downloaded files for independent decoding. Treat camera and image-scanner validation as a pre-release manual test, not a passed test.

## 4. Remaining Risks

- Vercel dashboard Deployment Protection is not configurable in `vercel.json`; it must be enabled in the project settings. Preview protection is not confirmed until the setting is applied.
- Production response headers and Vercel HTTPS redirects need to be checked after deployment.
- The enforced CSP allows inline style attributes for QR customization. Inline scripts, event-handler attributes, and `eval` remain disallowed.
- QR scanning, downloaded-code decoding, and camera selection require a manual browser/device check before release. Never open a scanned destination unless it is trusted.
- Git history was unavailable because this workspace does not contain `.git`. Repeat a secret scan against the actual remote repository. If a credential is found in current files, logs, or history, revoke/rotate it immediately and remove it from active deployments.
- Dependency auditing detects known advisories, not compromised package releases or all supply-chain risk. Keep the lockfile reviewed and rerun `npm audit` during updates.
- HSTS is configured for one year without `includeSubDomains` or preload. Add those only after confirming every affected subdomain supports HTTPS.
- Client-side encryption cannot guarantee memory erasure, protect a compromised browser/device, or hide traffic metadata from the hosting/network provider.

## 6. Security Review Addendum (2026-12-11)

- `npm audit --json`: **0 known vulnerabilities** across 165 installed dependency entries (7 production, 156 development, 83 optional; counts overlap by dependency role).
- Closed an image resource-exhaustion gap: PNG inflate now streams with an output ceiling derived from declared dimensions, and PNG/JPEG/WebP dimensions are checked from a bounded header read before browser image decoding. The same validation now covers steganography covers/receivers, QR scan uploads, and center logos; the existing post-decode pixel checks remain as defense in depth.
- Hardened the optional `server.js`: it binds to loopback only, serves the production `dist` directory rather than the project root, supports only GET/HEAD, applies restrictive response headers, and uses the SPA fallback for extensionless routes. Vite development and preview servers also now bind to loopback by default.
- Added regression tests for oversized PNG inflate output and pre-decode image dimension checks. `npm test`: **15 passed**. `npm run build`: passed; Vite still reports the existing QR-only chunk-size warning (>500 kB minified).
- Manual HTTP smoke check of the optional static server: `/qr-generator` returned 200 with CSP/security headers; `/server.js` and a missing asset returned 404; POST returned 405. Physical camera hardware/permission behavior and deployed Vercel headers remain unverified.

## 5. Vercel Deployment Instructions

1. Deploy through the existing Vercel project workflow; no deployment was initiated during this audit. Ensure the project builds with `npm run build` and serves `dist` as a Vite static site.
2. In Vercel, open **Project Settings → Deployment Protection**. Select **Standard Protection** with **Vercel Authentication** (or the organization's approved protection method). Standard Protection protects preview deployments while keeping production domains public. Do not select **All Deployments**, which would also protect production.
3. After deployment, check the root and both tool routes:

   ```sh
   curl -sSI https://YOUR_DOMAIN/
   curl -sSI https://YOUR_DOMAIN/text-encrypt
   curl -sSI https://YOUR_DOMAIN/qr-generator
   ```

   Confirm the response includes `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`. Verify HTTP redirects to HTTPS.
4. Confirm a preview URL requires Vercel authentication while the production domain remains publicly accessible.
5. In current Chrome/Firefox/Safari, exercise text encrypt/decrypt with a wrong password, generate and decode each QR export, scan a QR from an uploaded independent image, and test camera permission/rear-camera selection over HTTPS. Review the browser console for CSP violations before release.

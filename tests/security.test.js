import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const vercel = JSON.parse(await readFile(new URL("../vercel.json", import.meta.url), "utf8"));
const headers = new Map(vercel.headers[0].headers.map(({ key, value }) => [key.toLowerCase(), value]));

test("Vercel serves security headers and the SPA route fallback", () => {
  assert.equal(vercel.rewrites.some((rewrite) => rewrite.destination === "/index.html"), true);
  assert.match(headers.get("strict-transport-security"), /max-age=31536000/);
  assert.equal(headers.get("x-content-type-options"), "nosniff");
  assert.equal(headers.get("x-frame-options"), "DENY");
  assert.match(headers.get("permissions-policy"), /camera=\(self\)/);
});

test("CSP blocks script injection and permits only required local media", () => {
  const csp = headers.get("content-security-policy");
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /script-src-attr 'none'/);
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /img-src 'self' data: blob:/);
  assert.match(csp, /style-src-attr 'unsafe-inline'/);
  assert.doesNotMatch(csp, /script-src[^;]*unsafe-(?:inline|eval)/);
});

test("repository ignores local secrets and generated dependencies", async () => {
  const ignoreRules = await readFile(new URL("../.gitignore", import.meta.url), "utf8");
  for (const rule of ["node_modules/", "dist/", ".vercel/", ".env", ".env.*", "!.env.example", "*.pem", "*.key"]) {
    assert.ok(ignoreRules.split(/\r?\n/).includes(rule), `Missing ignore rule: ${rule}`);
  }
});

test("Vite scripts do not override loopback-only host configuration", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.match(packageJson.scripts.dev, /--host 127\.0\.0\.1/);
  assert.match(packageJson.scripts.preview, /--host 127\.0\.0\.1/);
  assert.doesNotMatch(packageJson.scripts.dev + packageJson.scripts.preview, /0\.0\.0\.0/);
});

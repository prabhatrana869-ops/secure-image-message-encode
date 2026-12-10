import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

// Serve only the production bundle. Never expose source, environment files, or
// project metadata through this convenience server.
const root = resolve(fileURLToPath(new URL("./dist", import.meta.url)));
const port = Number(process.env.PORT) || 4173;
const host = "127.0.0.1";
const securityHeaders = {
  "Content-Security-Policy": "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self'; connect-src 'self'; frame-src 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(self), microphone=(), geolocation=()",
};
const mime = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
};

const server = createServer(async (request, response) => {
  try {
    if (request.method !== "GET" && request.method !== "HEAD") {
      response.writeHead(405, { ...securityHeaders, "Allow": "GET, HEAD" }).end("Method not allowed");
      return;
    }
    let pathname;
    try { pathname = decodeURIComponent(new URL(request.url, "http://pixel-secret.invalid").pathname); }
    catch {
      response.writeHead(400, { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" }).end("Bad request");
      return;
    }
    const relative = pathname === "/" || !extname(pathname) ? "index.html" : pathname.slice(1);
    const path = resolve(root, relative);
    if (path !== root && !path.startsWith(root + sep)) {
      response.writeHead(403, { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" }).end("Forbidden");
      return;
    }
    const content = await readFile(path);
    response.writeHead(200, { ...securityHeaders, "Content-Type": mime[extname(path)] ?? "application/octet-stream", "Cache-Control": "no-store" });
    response.end(request.method === "HEAD" ? undefined : content);
  } catch {
    response.writeHead(404, { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }).end("Not found");
  }
});

server.listen(port, host, () => {
  console.log(`Local URL:   http://localhost:${port}`);
  console.log("Bound to loopback only; LAN access is disabled.");
});

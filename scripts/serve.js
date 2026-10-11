#!/usr/bin/env node
/**
 * Tiny zero-dependency static server for trying the demo locally:
 *
 *   npm run demo   →   http://127.0.0.1:8080/demo/
 *
 * Why it exists: browsers refuse to load ES modules from file:// URLs, so the
 * demo has to be served over http. Development use only:
 *  - listens on 127.0.0.1 only (not reachable from the network),
 *  - read-only (GET/HEAD) and serves only the demo/ and src/ folders,
 *  - rejects path traversal ("/demo/../../etc/passwd").
 *
 * @author Gana Waleed
 * @license MIT
 */
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const PORT = Number(process.env.PORT) || 8080;
const ALLOWED_DIRS = ['demo', 'src'].map((dir) => resolve(ROOT, dir) + sep);
const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};

const server = createServer(async (req, res) => {
  const send = (status, headers = {}) => res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', ...headers }).end();
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(405);

  const { pathname } = new URL(req.url ?? '/', 'http://localhost');
  if (pathname === '/') return send(302, { Location: '/demo/' });

  let path;
  try {
    path = decodeURIComponent(pathname);
  } catch {
    return send(400);
  }
  if (path.endsWith('/')) path += 'index.html';

  // resolve() collapses any "..", so we only have to check where we ended up.
  const file = resolve(ROOT, `.${path}`);
  const type = CONTENT_TYPES[extname(file)];
  if (!ALLOWED_DIRS.some((dir) => file.startsWith(dir)) || !type) return send(404);

  try {
    const body = await readFile(file);
    res.writeHead(200, {
      'Content-Type': type,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
    });
    res.end(req.method === 'HEAD' ? undefined : body);
  } catch {
    send(404);
  }
});

server.on('error', (error) => {
  if (/** @type {NodeJS.ErrnoException} */ (error).code === 'EADDRINUSE') {
    console.error(`Port ${PORT} is already in use. Try another one, e.g.: PORT=8081 npm run demo`);
    process.exit(1);
  }
  throw error;
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`PhishGuard demo running at http://127.0.0.1:${PORT}/demo/  (Ctrl+C to stop)`);
});

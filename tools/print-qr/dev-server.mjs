#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
// The verification page of a printed QR (specs/print-qr.md) in front of the
// API of a node, for whoever works on the page without running a node:
//
//   pqcd print page --out /tmp/verify.html          # prints the policy too
//   node tools/print-qr/dev-server.mjs --page /tmp/verify.html \
//        --csp "<the Content-Security-Policy printed above>" \
//        [--api https://pqchain.agwswebconsulting.it] [--port 8791]
//
// GET /v/<id>   the page, with the headers a node sends (the policy included,
//               so that a script or a style the policy does not name fails
//               here as it would in production)
// GET /v1/...   passed on to the API
//
// It listens on the loopback interface only. No dependency.

import { readFileSync } from 'node:fs';
import http from 'node:http';

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const at = args.indexOf(name);
  return at >= 0 && args[at + 1] ? args[at + 1] : fallback;
};
const pagePath = option('--page');
const csp = option('--csp');
const api = option('--api', 'https://pqchain.agwswebconsulting.it').replace(/\/+$/, '');
const port = Number(option('--port', '8791'));
if (!pagePath || !csp) {
  console.error('usage: dev-server.mjs --page <file.html> --csp "<policy>" [--api <url>] [--port <n>]');
  process.exit(2);
}

const headers = {
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': csp,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cache-Control': 'no-store',
};

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, 'http://localhost');
  if (request.method !== 'GET') {
    response.writeHead(405).end();
    return;
  }
  if (/^\/v\/[^/]+\/?$/.test(url.pathname)) {
    const ok = /^\/v\/[0-9a-fA-F]{64}\/?$/.test(url.pathname);
    let page = readFileSync(pagePath, 'utf8');
    if (!ok) {
      page = page.replace('data-view="ok"', 'data-view="badid"');
    }
    response.writeHead(ok ? 200 : 400, headers).end(page);
    return;
  }
  if (url.pathname.startsWith('/v1/')) {
    try {
      const upstream = await fetch(api + url.pathname + url.search);
      const body = Buffer.from(await upstream.arrayBuffer());
      response
        .writeHead(upstream.status, {
          'Content-Type': upstream.headers.get('content-type') || 'application/json',
        })
        .end(body);
    } catch (error) {
      response.writeHead(502, { 'Content-Type': 'application/json' })
        .end(JSON.stringify({ error: 'UPSTREAM', message: String(error) }));
    }
    return;
  }
  response.writeHead(404, { 'Content-Type': 'text/plain' }).end('not found\n');
});

server.listen(port, 'localhost', () => {
  console.log(`page: http://localhost:${port}/v/<attestation id>?d=<digest>   (API: ${api})`);
});

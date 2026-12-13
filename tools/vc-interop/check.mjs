// SPDX-License-Identifier: BUSL-1.1
import * as vc from '@digitalbazaar/vc';
import jsonld from 'jsonld';
import fs from 'node:fs';
const cred = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
// 1. structural rules of the VC Data Model 2.0, as Digital Bazaar's library applies them
try { vc._checkCredential({ credential: cred, mode: 'verify' }); console.log('checkCredential (Digital Bazaar): OK'); }
catch (e) { console.log('checkCredential: FAIL —', e.message); process.exitCode = 1; }
// 2. JSON-LD: every term must be defined by the contexts (safe mode drops nothing silently)
const loader = vc.defaultDocumentLoader;
try {
  const ex = await jsonld.expand(cred, { documentLoader: loader, safe: true });
  const types = ex[0]['@type'];
  console.log('JSON-LD expand (safe): OK — types', JSON.stringify(types));
  const n = await jsonld.canonize(cred, { documentLoader: loader, safe: true, algorithm: 'URDNA2015', format: 'application/n-quads' });
  console.log('canonical form:', n.split('\n').filter(Boolean).length, 'statements');
} catch (e) { console.log('JSON-LD: FAIL —', e.name, (e.message||'').slice(0,300), JSON.stringify(e.details||{}).slice(0,300)); process.exitCode = 1; }
console.log('context:', JSON.stringify(cred['@context']), '| type:', JSON.stringify(cred.type), '| validFrom:', cred.validFrom, '| issuer:', JSON.stringify(cred.issuer).slice(0,120));

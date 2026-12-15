#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Checks a built viper-evidence WebAssembly module the way a page uses it:
//
//   scripts/build-verifier-wasm.sh /tmp/out
//   node tools/verifier-wasm/check.mjs /tmp/out/viper-evidence.wasm
//
// 1. the module has no imports (it is given nothing of its host);
// 2. on the real evidence file of crates/viper-evidence-wasm/tests/ it
//    recognises the sealed document, refuses another one, verifies the seal
//    with no document, and refuses a file with one flipped digit;
// 3. on the evidence of a folder anchored as one object it recognises one of
//    the files of the folder and refuses another file.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const wasmPath = process.argv[2];
if (!wasmPath) {
  console.error('usage: check.mjs <viper-evidence.wasm>');
  process.exit(2);
}
const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../crates/viper-evidence-wasm/tests');
const evidence = fs.readFileSync(path.join(fixtures, 'testnet7.evidence.json'));
const document = fs.readFileSync(path.join(fixtures, 'testnet7-document.txt'));

let failed = 0;
const check = (what, ok) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) failed += 1;
};

const bytes = fs.readFileSync(wasmPath);
const module = new WebAssembly.Module(bytes);
check('the module has no imports', WebAssembly.Module.imports(module).length === 0);
const names = WebAssembly.Module.exports(module).map((e) => e.name);
for (const name of ['memory', 've_alloc', 've_free', 've_doc_new', 've_doc_update', 've_verify']) {
  check(`exports ${name}`, names.includes(name));
}

const x = new WebAssembly.Instance(module, {}).exports;
const put = (b) => {
  const p = x.ve_alloc(b.length);
  new Uint8Array(x.memory.buffer, p, b.length).set(b);
  return p;
};
function verdict(ev, doc) {
  let handle = 0;
  if (doc) {
    handle = x.ve_doc_new();
    for (let off = 0; off < doc.length; off += 7) {
      const piece = doc.subarray(off, off + 7);
      const p = put(piece);
      x.ve_doc_update(handle, p, piece.length);
      x.ve_free(p, piece.length);
    }
  }
  const p = put(ev);
  const out = x.ve_verify(p, ev.length, handle);
  x.ve_free(p, ev.length);
  const len = new DataView(x.memory.buffer).getUint32(out, true);
  const json = new TextDecoder().decode(new Uint8Array(x.memory.buffer, out + 4, len));
  x.ve_free(out, 4 + len);
  return JSON.parse(json);
}

let v = verdict(evidence, document);
check('the sealed document is recognised', v.ok === true && v.report.document_matched === true);
check('the network is the one compiled in', v.ok === true && v.report.network.chain_id === 'viper-testnet-7' && v.report.network.known_network === true);
v = verdict(evidence, Buffer.from('another document'));
check('another document fails on the fingerprint', v.ok === false && v.check === 'document.fingerprint');
v = verdict(evidence, null);
check('no document: verified, nothing compared', v.ok === true && v.report.document_matched === false);
const objectEvidence = fs.readFileSync(path.join(fixtures, 'testnet7-object.evidence.json'));
const objectPart = fs.readFileSync(path.join(fixtures, 'testnet7-object-part.txt'));
v = verdict(objectEvidence, objectPart);
check('a file of an anchored folder is recognised', v.ok === true && v.report.document_matched === true && v.report.object.part === 'allegati/b.txt');
v = verdict(objectEvidence, Buffer.from('another file'));
check('another file is not part of the folder', v.ok === false && v.check === 'document.fingerprint');
const text = evidence.toString('utf8');
const at = text.search(/"[0-9a-f]{2000,}"/) + 1000;
const flipped = Buffer.from(text.slice(0, at) + (text[at] === '0' ? '1' : '0') + text.slice(at + 1));
check('one flipped digit fails', verdict(flipped, null).ok === false);
check('not an evidence file fails on the format', verdict(Buffer.from('{}'), null).check === 'format');

if (failed) {
  console.error(`${failed} check(s) failed`);
  process.exit(1);
}
console.log('viper-evidence.wasm: all checks passed');

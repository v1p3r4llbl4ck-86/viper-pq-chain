#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
// Tests of the script of the verification page (crates/pqcd/src/print/page/verify.js)
// under Node: the SHA-3 it computes in the browser against the vectors of
// FIPS 202 and against Node's own implementation, the reading of the
// reference, the batch path, and what it shows of an evidence file.
//
//   node tools/print-qr/test-verify-js.mjs [--evidence <file.evidence.json>]...
//
// With --evidence, the summary of each real evidence file is printed as JSON
// (the Rust test compares it with what the offline verifier reports).
// Exits non-zero on the first failure. No dependency.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
const scriptPath = process.env.VIPER_VERIFY_JS ||
  join(here, '..', '..', 'crates', 'pqcd', 'src', 'print', 'page', 'verify.js');
vm.runInThisContext(readFileSync(scriptPath, 'utf8'), { filename: scriptPath });
const V = globalThis.ViperVerify;

let checks = 0;
function equal(actual, expected, what) {
  checks++;
  if (actual !== expected) {
    console.error(`FAIL ${what}\n  got      ${actual}\n  expected ${expected}`);
    process.exit(1);
  }
}
const enc = (text) => new TextEncoder().encode(text);
const hex = V.toHex;

// ── FIPS 202 vectors (NIST example values) ──────────────────────────────────
equal(hex(V.sha3(384, enc(''))),
  '0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004',
  'SHA3-384 of the empty string');
equal(hex(V.sha3(384, enc('abc'))),
  'ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25',
  'SHA3-384 of "abc"');
equal(hex(V.sha3(384, enc('abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu'))),
  '79407d3b5916b59c3e30b09822974791c313fb9ecc849e406f23592d04f625dc8c709b98b43b3852b337216179aa7fc7',
  'SHA3-384 of the 896-bit message');
equal(hex(V.sha3(512, enc(''))),
  'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
  'SHA3-512 of the empty string');
equal(hex(V.sha3(512, enc('abc'))),
  'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
  'SHA3-512 of "abc"');

// One million "a", fed in uneven pieces: the streaming path of a file.
{
  const million = new Uint8Array(1000000).fill(0x61);
  const h384 = new V.Sha3(384);
  const h512 = new V.Sha3(512);
  for (let at = 0, step = 1; at < million.length; at += step, step = (step * 7 + 3) % 4099 + 1) {
    h384.update(million.subarray(at, at + step));
    h512.update(million.subarray(at, at + step));
  }
  equal(hex(h384.digest()),
    'eee9e24d78c1855337983451df97c8ad9eedf256c6334f8e948d252d5e0e76847aa0774ddb90a842190d2c558b4b8340',
    'SHA3-384 of one million "a"');
  equal(hex(h512.digest()),
    '3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87',
    'SHA3-512 of one million "a"');
}

// Every length around the block boundaries (104 and 72 bytes), and some
// longer ones, against Node's SHA-3.
{
  let seed = 0x9e3779b9;
  const next = () => {
    seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0;
    return seed & 0xff;
  };
  const lengths = [];
  for (let n = 0; n <= 320; n++) lengths.push(n);
  lengths.push(1023, 1024, 1039, 1040, 1041, 4096, 65537);
  for (const n of lengths) {
    const data = new Uint8Array(n);
    for (let i = 0; i < n; i++) data[i] = next();
    equal(hex(V.sha3(384, data)), createHash('sha3-384').update(data).digest('hex'),
      `SHA3-384 of ${n} bytes against node:crypto`);
    equal(hex(V.sha3(512, data)), createHash('sha3-512').update(data).digest('hex'),
      `SHA3-512 of ${n} bytes against node:crypto`);
  }
}

// ── base64url ───────────────────────────────────────────────────────────────
equal(hex(V.b64urlDecode('AAECAwQF')), '000102030405', 'base64url');
equal(hex(V.b64urlDecode('-_8')), 'fbff', 'base64url with - and _');
equal(V.b64urlDecode('AAE='), null, 'padding is refused');
equal(V.b64urlDecode('AA+/'), null, 'the standard alphabet is refused');
equal(V.b64urlDecode('AAF'), null, 'non-canonical trailing bits are refused');
equal(V.b64urlDecode('A'), null, 'an impossible length is refused');

// ── The reference ───────────────────────────────────────────────────────────
const b64url = (bytes) => Buffer.from(bytes).toString('base64url');
const id = '8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3';
const digestB = createHash('sha3-384').update('b').digest();
{
  const ref = V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}`);
  equal(ref.error, null, 'a plain reference parses');
  equal(ref.id, id, 'its id');
  equal(ref.alg, 'sha3-384', 'its default hash function');
  equal(hex(ref.digest), digestB.toString('hex'), 'its digest');
  equal(ref.path, null, 'no path');
  equal(V.parseReference(`/v/${id.toUpperCase()}/`, '').id, id, 'an upper-case id, a trailing slash');
  equal(V.parseReference(`/v/${id}`, '').digest, null, 'no d=: no digest');
  equal(V.parseReference(`/v/${id}`, '').error, null, 'no d=: not an error');
  equal(V.parseReference(`/v/${id.slice(2)}`, '').error, 'badId', 'a short id');
  equal(V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&d=${b64url(digestB)}`).error, 'badRef', 'd= twice');
  equal(V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&a=md5`).error, 'badRef', 'an unknown a=');
  equal(V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&a=sha3-512`).error, 'badRef', 'a digest of the wrong length');
  equal(V.parseReference(`/v/${id}`, `?d=${b64url(digestB).slice(4)}`).error, 'badRef', 'a short digest');
  equal(V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&p=${b64url(new Uint8Array(50))}`).error, 'badRef', 'a path of 50 bytes');
  equal(V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&p=${b64url(new Uint8Array(49).fill(2))}`).error, 'badRef', 'a side byte of 2');
  equal(V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&p=${b64url(new Uint8Array(49 * 21))}`).error, 'badRef', 'a path of 21 steps');
  equal(V.parseReference(`/v/${id}`, `?p=`).error, 'badRef', 'a path without a digest');
  equal(V.parseReference(`/v/${id}`, `?utm=1&d=${b64url(digestB)}&x`).error, null, 'unknown parameters are ignored');
  const sha512 = createHash('sha512').update('b').digest();
  equal(V.parseReference(`/v/${id}`, `?a=sha-512&d=${b64url(sha512)}`).alg, 'sha-512', 'a= before d=');
}

// ── The batch of specs/document-batch.md: documents a, b, c ─────────────────
const sha = (...parts) => {
  const h = createHash('sha3-384');
  for (const part of parts) h.update(part);
  return h.digest();
};
const leaf = (doc) => sha('VIPER-BATCH-LEAF-V1', Buffer.from([1]), createHash('sha3-384').update(doc).digest());
const branch = (l, r) => sha('VIPER-BATCH-BRANCH-V1', l, r);
const ROOT = '11dc8b8119eb8008a844dcb7ae8af6a7848c4acf7e47f4379c7cbb90895399b99dfe2492678d155f7920adf2196891ca';
equal(branch(branch(leaf('a'), leaf('b')), leaf('c')).toString('hex'), ROOT, 'the test vector of the batch specification');
// b: sibling a on the left, then sibling c on the right.
const pathB = Buffer.concat([Buffer.from([0]), leaf('a'), Buffer.from([1]), leaf('c')]);
const refB = V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&p=${b64url(pathB)}`);
equal(refB.error, null, 'a reference with a path parses');
equal(refB.path.length, 2, 'two steps');
equal(hex(V.batchRoot(refB.alg, refB.digest, refB.path)), ROOT, 'the path folds to the root');

const batchRecord = {
  schema_id: V.BATCH_SCHEMA_ID,
  long_term: { fingerprint_alg: 'sha3-384', fingerprint: ROOT },
};
const singleRecord = {
  schema_id: '03'.repeat(32),
  long_term: { fingerprint_alg: 'sha3-384', fingerprint: digestB.toString('hex') },
};
const refPlain = V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}`);
const refOther = V.parseReference(`/v/${id}`, `?d=${b64url(createHash('sha3-384').update('x').digest())}`);
const refOtherPath = V.parseReference(`/v/${id}`, `?d=${b64url(createHash('sha3-384').update('x').digest())}&p=${b64url(pathB)}`);
const refSha384 = V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&a=sha-384`);
const refEmptyPath = V.parseReference(`/v/${id}`, `?d=${b64url(digestB)}&p=`);
equal(V.membership(refB, batchRecord), 'member', 'a document of the batch');
equal(V.membership(refOtherPath, batchRecord), 'notMember', 'another document with the same path');
equal(V.membership(refPlain, batchRecord), 'batchNoPath', 'a batch and no path');
equal(V.membership(refEmptyPath, batchRecord), 'notMember', 'an empty path in a batch of three');
equal(V.membership(refEmptyPath, { schema_id: V.BATCH_SCHEMA_ID, long_term: { fingerprint_alg: 'sha3-384', fingerprint: leaf('b').toString('hex') } }), 'member', 'a batch of one document');
equal(V.membership(refPlain, singleRecord), 'member', 'the one document of an attestation');
equal(V.membership(refOther, singleRecord), 'notMember', 'another document');
equal(V.membership(refB, singleRecord), 'notMember', 'a path for an attestation that is no batch');
equal(V.membership(refSha384, singleRecord), 'notMember', 'the same bytes under another hash function');
equal(V.membership(V.parseReference(`/v/${id}`, ''), singleRecord), 'noDigest', 'no digest');
equal(V.membership(refPlain, { schema_id: '03'.repeat(32) }), 'noFingerprint', 'no long-lived fingerprint');
equal(V.membership(refPlain, { schema_id: '03'.repeat(32), long_term: { fingerprint_alg: 'sha3-384', fingerprint: digestB.toString('hex').toUpperCase() } }), 'member', 'an upper-case fingerprint');

// ── Anchors, as displayed ───────────────────────────────────────────────────
{
  // A Bitcoin attestation at height 861234 (varuint d2 c8 34), then a pending one.
  const ots = '00aabb' + '0588960d73d71901' + '03' + 'b2c834' + 'ff' + '83dfe30d2ef90c8e' + '0403616263';
  const s = V.otsSummary(ots);
  equal(JSON.stringify(s), JSON.stringify({ bitcoin: [0x32 + (0x48 << 7) + (0x34 << 14)], pending: 1 }), 'the summary of an OpenTimestamps proof');
  equal(JSON.stringify(V.otsSummary('00')), JSON.stringify({ bitcoin: [], pending: 0 }), 'a proof with no attestation');
  // GeneralizedTime 20261208134212Z, and one with a fraction.
  const time = (text) => '18' + text.length.toString(16).padStart(2, '0') + Buffer.from(text).toString('hex');
  equal(V.tsaGenTime('3082' + time('20261208134212Z') + '0500'), Date.UTC(2026, 11, 8, 13, 42, 12) / 1000, 'a genTime');
  equal(V.tsaGenTime('3082' + time('20261208134212.123Z') + time('20991231235959Z')), Date.UTC(2026, 11, 8, 13, 42, 12) / 1000, 'a genTime with a fraction, the first one wins');
  equal(V.tsaGenTime('30820500'), null, 'no time');
  equal(V.utc(1796737332), '2026-12-08 13:42:12 UTC', 'a time as shown');
}

// ── Real evidence files ─────────────────────────────────────────────────────
const args = process.argv.slice(2);
const summaries = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--evidence' && args[i + 1]) {
    const evidence = JSON.parse(readFileSync(args[++i], 'utf8'));
    summaries.push(V.summarize(evidence));
  }
}
if (summaries.length) {
  console.log(JSON.stringify(summaries));
} else {
  console.log(`ok: ${checks} checks`);
}

// SPDX-License-Identifier: BUSL-1.1
// Verification page of a printed QR (specs/print-qr.md, "The page").
//
// One file, no dependency. The first half is pure functions (hashes, the
// reference, the batch path, the summary of an evidence file): under Node
// they are exported as `globalThis.ViperVerify` and tested by
// tools/print-qr/test-verify-js.mjs. The second half drives the page.
(function (root) {
  'use strict';

  // ── Keccak-f[1600] and SHA-3 (FIPS 202) ───────────────────────────────────
  // A lane is two 32-bit words: s[2i] the low half, s[2i + 1] the high half.

  var RC = new Uint32Array([
    0x00000001, 0x00000000, 0x00008082, 0x00000000, 0x0000808a, 0x80000000,
    0x80008000, 0x80000000, 0x0000808b, 0x00000000, 0x80000001, 0x00000000,
    0x80008081, 0x80000000, 0x00008009, 0x80000000, 0x0000008a, 0x00000000,
    0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a, 0x00000000,
    0x8000808b, 0x00000000, 0x0000008b, 0x80000000, 0x00008089, 0x80000000,
    0x00008003, 0x80000000, 0x00008002, 0x80000000, 0x00000080, 0x80000000,
    0x0000800a, 0x00000000, 0x8000000a, 0x80000000, 0x80008081, 0x80000000,
    0x00008080, 0x80000000, 0x80000001, 0x00000000, 0x80008008, 0x80000000
  ]);
  // Rotation of lane x + 5y.
  var ROT = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8,
    18, 2, 61, 56, 14
  ];

  function keccakF(s, b, c) {
    var round, x, y, i, j, r, lo, hi, p, n, dl, dh, i1, i2;
    for (round = 0; round < 24; round++) {
      // theta
      for (x = 0; x < 5; x++) {
        c[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
        c[2 * x + 1] =
          s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
      }
      for (x = 0; x < 5; x++) {
        p = 2 * ((x + 4) % 5);
        n = 2 * ((x + 1) % 5);
        dl = c[p] ^ ((c[n] << 1) | (c[n + 1] >>> 31));
        dh = c[p + 1] ^ ((c[n + 1] << 1) | (c[n] >>> 31));
        for (y = 0; y < 50; y += 10) {
          s[2 * x + y] ^= dl;
          s[2 * x + y + 1] ^= dh;
        }
      }
      // rho and pi
      for (x = 0; x < 5; x++) {
        for (y = 0; y < 5; y++) {
          i = 2 * (x + 5 * y);
          j = 2 * (y + 5 * ((2 * x + 3 * y) % 5));
          r = ROT[x + 5 * y];
          lo = s[i];
          hi = s[i + 1];
          if (r === 0) {
            b[j] = lo;
            b[j + 1] = hi;
          } else if (r < 32) {
            b[j] = (lo << r) | (hi >>> (32 - r));
            b[j + 1] = (hi << r) | (lo >>> (32 - r));
          } else if (r === 32) {
            b[j] = hi;
            b[j + 1] = lo;
          } else {
            r -= 32;
            b[j] = (hi << r) | (lo >>> (32 - r));
            b[j + 1] = (lo << r) | (hi >>> (32 - r));
          }
        }
      }
      // chi
      for (y = 0; y < 50; y += 10) {
        for (x = 0; x < 5; x++) {
          i = y + 2 * x;
          i1 = y + 2 * ((x + 1) % 5);
          i2 = y + 2 * ((x + 2) % 5);
          s[i] = b[i] ^ (~b[i1] & b[i2]);
          s[i + 1] = b[i + 1] ^ (~b[i1 + 1] & b[i2 + 1]);
        }
      }
      // iota
      s[0] ^= RC[2 * round];
      s[1] ^= RC[2 * round + 1];
    }
  }

  // SHA3-384 (bits = 384) or SHA3-512 (bits = 512), fed in pieces.
  function Sha3(bits) {
    if (bits !== 384 && bits !== 512) {
      throw new Error('SHA3-' + bits + ' is not supported');
    }
    this.outLen = bits / 8;
    this.rate = 200 - 2 * this.outLen;
    this.s = new Uint32Array(50);
    this.b = new Uint32Array(50);
    this.c = new Uint32Array(10);
    this.pos = 0;
    this.done = false;
  }
  Sha3.prototype.xorByte = function (index, value) {
    this.s[index >>> 2] ^= value << (8 * (index & 3));
  };
  Sha3.prototype.update = function (bytes) {
    if (this.done) {
      throw new Error('the hash was already read');
    }
    var i, pos = this.pos, rate = this.rate, s = this.s;
    for (i = 0; i < bytes.length; i++) {
      s[pos >>> 2] ^= bytes[i] << (8 * (pos & 3));
      pos++;
      if (pos === rate) {
        keccakF(s, this.b, this.c);
        pos = 0;
      }
    }
    this.pos = pos;
    return this;
  };
  Sha3.prototype.digest = function () {
    if (!this.done) {
      this.xorByte(this.pos, 0x06);
      this.xorByte(this.rate - 1, 0x80);
      keccakF(this.s, this.b, this.c);
      this.done = true;
    }
    var out = new Uint8Array(this.outLen), i;
    for (i = 0; i < this.outLen; i++) {
      out[i] = (this.s[i >>> 2] >>> (8 * (i & 3))) & 0xff;
    }
    return out;
  };

  function sha3(bits, bytes) {
    return new Sha3(bits).update(bytes).digest();
  }

  // ── Bytes ─────────────────────────────────────────────────────────────────

  function toHex(bytes) {
    var out = '', i;
    for (i = 0; i < bytes.length; i++) {
      out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
  }

  function fromHex(text) {
    if (typeof text !== 'string' || text.length % 2 !== 0 || /[^0-9a-fA-F]/.test(text)) {
      return null;
    }
    var out = new Uint8Array(text.length / 2), i;
    for (i = 0; i < out.length; i++) {
      out[i] = parseInt(text.substr(2 * i, 2), 16);
    }
    return out;
  }

  function ascii(text) {
    var out = new Uint8Array(text.length), i;
    for (i = 0; i < text.length; i++) {
      out[i] = text.charCodeAt(i) & 0xff;
    }
    return out;
  }

  function concat(parts) {
    var length = 0, i, at = 0, out;
    for (i = 0; i < parts.length; i++) {
      length += parts[i].length;
    }
    out = new Uint8Array(length);
    for (i = 0; i < parts.length; i++) {
      out.set(parts[i], at);
      at += parts[i].length;
    }
    return out;
  }

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  // base64url without padding, canonical: null for anything else.
  function b64urlDecode(text) {
    if (typeof text !== 'string' || text.length % 4 === 1) {
      return null;
    }
    var out = new Uint8Array(Math.floor((text.length * 3) / 4));
    var acc = 0, bits = 0, at = 0, i, v;
    for (i = 0; i < text.length; i++) {
      v = B64.indexOf(text.charAt(i));
      if (v < 0) {
        return null;
      }
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[at++] = (acc >>> bits) & 0xff;
        acc &= (1 << bits) - 1;
      }
    }
    // Left-over bits must be zero: one text for one value.
    return acc === 0 ? out : null;
  }

  // ── The reference ─────────────────────────────────────────────────────────

  var ALGS = {
    'sha3-384': { id: 1, len: 48 },
    'sha-384': { id: 2, len: 48 },
    'sha3-512': { id: 3, len: 64 },
    'sha-512': { id: 4, len: 64 }
  };
  var STEP = 49;
  var MAX_STEPS = 20;
  // SHAKE-256("VIPER-BATCH-ROOT-SHA3-384-V1"), 32 bytes: specs/document-batch.md.
  var BATCH_SCHEMA_ID = 'ba4727529c8f59ed433fdf9326ab3499f510bb0a16837d9f9c59e0ba9a3cdcd3';

  // The reference of a page address: `pathname` and `search` of the location.
  // { id, alg, digest, path, error }: `error` is a key of the texts when the
  // reference cannot be read; `digest` is null when the address has no d=.
  function parseReference(pathname, search) {
    var ref = { id: null, alg: 'sha3-384', digest: null, path: null, error: null };
    var m = /\/v\/([0-9a-fA-F]{64})\/?$/.exec(pathname || '');
    if (!m) {
      ref.error = 'badId';
      return ref;
    }
    ref.id = m[1].toLowerCase();
    var seen = {}, pairs = (search || '').replace(/^\?/, '').split('&'), i, eq, key, value;
    var d = null, p = null;
    for (i = 0; i < pairs.length; i++) {
      if (!pairs[i]) {
        continue;
      }
      eq = pairs[i].indexOf('=');
      key = eq < 0 ? pairs[i] : pairs[i].slice(0, eq);
      value = eq < 0 ? '' : pairs[i].slice(eq + 1);
      if (key !== 'd' && key !== 'a' && key !== 'p') {
        continue;
      }
      if (seen[key]) {
        ref.error = 'badRef';
        return ref;
      }
      seen[key] = true;
      if (key === 'd') {
        d = value;
      } else if (key === 'p') {
        p = value;
      } else if (!Object.prototype.hasOwnProperty.call(ALGS, value)) {
        ref.error = 'badRef';
        return ref;
      } else {
        ref.alg = value;
      }
    }
    if (d === null) {
      if (p !== null || seen.a) {
        ref.error = 'badRef';
      }
      return ref;
    }
    ref.digest = b64urlDecode(d);
    if (!ref.digest || ref.digest.length !== ALGS[ref.alg].len) {
      ref.digest = null;
      ref.error = 'badRef';
      return ref;
    }
    if (p !== null) {
      var raw = b64urlDecode(p), steps = [], side;
      if (!raw || raw.length % STEP !== 0 || raw.length / STEP > MAX_STEPS) {
        ref.error = 'badRef';
        return ref;
      }
      for (i = 0; i < raw.length; i += STEP) {
        side = raw[i];
        if (side !== 0 && side !== 1) {
          ref.error = 'badRef';
          return ref;
        }
        steps.push({ side: side === 0 ? 'left' : 'right', hash: raw.subarray(i + 1, i + STEP) });
      }
      ref.path = steps;
    }
    return ref;
  }

  // Root of the batch tree a document leads to (specs/document-batch.md).
  function batchRoot(algName, digest, path) {
    var node = sha3(384, concat([ascii('VIPER-BATCH-LEAF-V1'), [ALGS[algName].id], digest]));
    var branch = ascii('VIPER-BATCH-BRANCH-V1'), i;
    for (i = 0; i < path.length; i++) {
      node = path[i].side === 'left'
        ? sha3(384, concat([branch, path[i].hash, node]))
        : sha3(384, concat([branch, node, path[i].hash]));
    }
    return node;
  }

  // Whether the document of the reference is the one the attestation record
  // fingerprints, or a document of the batch it anchors. Compares hashes;
  // checks no signature. One of: 'member', 'notMember', 'noDigest',
  // 'batchNoPath', 'noFingerprint'.
  function membership(ref, record) {
    if (!ref.digest) {
      return 'noDigest';
    }
    var lt = record && record.long_term;
    if (!lt || typeof lt.fingerprint !== 'string') {
      return 'noFingerprint';
    }
    var attested = lt.fingerprint.toLowerCase();
    if (String(record.schema_id).toLowerCase() === BATCH_SCHEMA_ID) {
      if (!ref.path) {
        return 'batchNoPath';
      }
      if (lt.fingerprint_alg !== 'sha3-384') {
        return 'notMember';
      }
      return toHex(batchRoot(ref.alg, ref.digest, ref.path)) === attested ? 'member' : 'notMember';
    }
    if (ref.path) {
      return 'notMember';
    }
    return lt.fingerprint_alg === ref.alg && toHex(ref.digest) === attested
      ? 'member'
      : 'notMember';
  }

  // ── What an evidence file says (read, not verified) ───────────────────────

  function rulesVersionAt(schedule, height) {
    var version = 1, i;
    for (i = 0; i < (schedule || []).length; i++) {
      if (schedule[i].activation_height <= height) {
        version = schedule[i].rules_version;
      }
    }
    return version;
  }

  // Unix seconds of a block header: nanoseconds from rules version 2 on.
  function blockSeconds(evidence, header) {
    var version = rulesVersionAt(evidence.network.rules_schedule, header.height);
    return version >= 2 ? Math.floor(header.timestamp / 1e9) : header.timestamp;
  }

  // Attestations at the end of an OpenTimestamps proof, found by their tags:
  // { bitcoin: [block heights], pending: n }. A summary for display: the
  // proof itself is checked by `pqcd evidence verify`.
  function otsSummary(proofHex) {
    var hex = String(proofHex || '').toLowerCase();
    var out = { bitcoin: [], pending: 0 };
    var BITCOIN = '0588960d73d71901', PENDING = '83dfe30d2ef90c8e';
    function varuint(at) {
      var value = 0, shift = 0, byte;
      for (;;) {
        byte = parseInt(hex.substr(at, 2), 16);
        if (isNaN(byte) || shift > 28) {
          return null;
        }
        value += (byte & 0x7f) * Math.pow(2, shift);
        at += 2;
        if (byte < 0x80) {
          return { value: value, next: at };
        }
        shift += 7;
      }
    }
    var at = 0, length, height;
    for (;;) {
      at = hex.indexOf(BITCOIN, at);
      if (at < 0) {
        break;
      }
      if (at % 2 === 0) {
        length = varuint(at + 16);
        height = length && varuint(length.next);
        if (height && out.bitcoin.indexOf(height.value) < 0) {
          out.bitcoin.push(height.value);
        }
      }
      at += 2;
    }
    at = 0;
    for (;;) {
      at = hex.indexOf(PENDING, at);
      if (at < 0) {
        break;
      }
      if (at % 2 === 0) {
        out.pending++;
      }
      at += 2;
    }
    return out;
  }

  // The time an RFC 3161 token states: the first GeneralizedTime of the DER,
  // which is the genTime of its TSTInfo (the certificates come after it).
  // Unix seconds, or null. For display: the token is checked by pqcd.
  function tsaGenTime(tokenHex) {
    var hex = String(tokenHex || '').toLowerCase();
    var re = /18([01][0-9a-f])((?:3[0-9]){14})((?:2e(?:3[0-9])+)?)5a/g, m, at, text;
    while ((m = re.exec(hex)) !== null) {
      at = m.index;
      if (at % 2 !== 0 || parseInt(m[1], 16) * 2 !== m[0].length - 4) {
        re.lastIndex = at + 1;
        continue;
      }
      text = '';
      for (var i = 0; i < 28; i += 2) {
        text += String.fromCharCode(parseInt(m[2].substr(i, 2), 16));
      }
      var ms = Date.UTC(
        +text.substr(0, 4), +text.substr(4, 2) - 1, +text.substr(6, 2),
        +text.substr(8, 2), +text.substr(10, 2), +text.substr(12, 2)
      );
      return isNaN(ms) ? null : Math.floor(ms / 1000);
    }
    return null;
  }

  // The facts of an evidence file the page shows.
  function summarize(evidence) {
    var record = evidence.state.attestation.record;
    var block = evidence.inclusion.block;
    var anchors = evidence.anchors || null;
    var out = {
      chainId: evidence.network.chain_id,
      attestationId: evidence.attestation_id,
      attester: record.attester,
      status: record.status,
      revokedAt: record.revocation ? record.revocation.revoked_at_height : null,
      isBatch: String(record.schema_id).toLowerCase() === BATCH_SCHEMA_ID,
      fingerprintAlg: record.long_term ? record.long_term.fingerprint_alg : null,
      blockHeight: block.header.height,
      blockSeconds: blockSeconds(evidence, block.header),
      signatures: (block.commit_signatures || []).length,
      stateHeight: evidence.state.block.header.height,
      stateSeconds: blockSeconds(evidence, evidence.state.block.header),
      anchors: null
    };
    if (anchors) {
      out.anchors = {
        firstHeight: anchors.first_height,
        lastHeight: anchors.last_height,
        ots: (anchors.ots || []).map(function (o) {
          var s = otsSummary(o.proof);
          return { calendar: o.calendar, bitcoin: s.bitcoin, pending: s.pending };
        }),
        tsa: (anchors.tsa || []).map(function (t) {
          return { url: t.url, genTime: tsaGenTime(t.token) };
        })
      };
    }
    return out;
  }

  function utc(seconds) {
    var d = new Date(seconds * 1000);
    function two(n) {
      return (n < 10 ? '0' : '') + n;
    }
    return d.getUTCFullYear() + '-' + two(d.getUTCMonth() + 1) + '-' + two(d.getUTCDate()) +
      ' ' + two(d.getUTCHours()) + ':' + two(d.getUTCMinutes()) + ':' + two(d.getUTCSeconds()) +
      ' UTC';
  }

  var api = {
    Sha3: Sha3,
    sha3: sha3,
    toHex: toHex,
    fromHex: fromHex,
    b64urlDecode: b64urlDecode,
    parseReference: parseReference,
    batchRoot: batchRoot,
    membership: membership,
    otsSummary: otsSummary,
    tsaGenTime: tsaGenTime,
    summarize: summarize,
    utc: utc,
    BATCH_SCHEMA_ID: BATCH_SCHEMA_ID
  };

  if (typeof document === 'undefined') {
    root.ViperVerify = api;
    return;
  }

  // ── The page ──────────────────────────────────────────────────────────────

  var TEXT = {
    it: {
      loading: 'Carico l’attestazione da questo nodo…',
      member: 'L’impronta nel QR appartiene a questa attestazione',
      memberBatch: 'L’impronta nel QR appartiene al lotto di questa attestazione',
      memberSub: 'Il documento con questa impronta risulta attestato nel blocco {h} del {t}.',
      notMember: 'L’impronta nel QR NON corrisponde a questa attestazione',
      notMemberSub: 'Il QR indica un documento che questa attestazione non copre. Non fidarti di questo foglio senza altri controlli.',
      noDigest: 'Attestazione trovata, ma l’indirizzo non indica un documento',
      noDigestSub: 'Manca l’impronta del documento (d=): qui sotto vedi solo i dati dell’attestazione.',
      batchNoPath: 'Attestazione di un lotto: il QR non dice quale documento',
      batchNoPathSub: 'Manca il percorso nel lotto (p=). L’appartenenza si controlla con il file di prova del documento.',
      noFingerprint: 'Questa attestazione non porta un’impronta confrontabile',
      noFingerprintSub: 'Non è un’attestazione di lunga durata: non dichiara con quale funzione è stato calcolato l’hash.',
      badRef: 'Il riferimento nel QR non è leggibile',
      badRefSub: 'L’indirizzo ha un parametro malformato (d=, a= o p=). Riprova a inquadrare il QR.',
      revoked: 'Attenzione: l’attestazione risulta REVOCATA dal blocco {h}.',
      notFound: 'Questo nodo non conosce l’attestazione.',
      rate: 'Troppe richieste da questo indirizzo: riprova tra un minuto.',
      unavailable: 'Questo nodo non può produrre il file di prova in questo momento.',
      netError: 'Non riesco a contattare il nodo. Controlla la connessione e riprova.',
      fNetwork: 'Rete',
      fAttestation: 'Attestazione',
      fDocument: 'Impronta del documento ({a})',
      fBlock: 'Blocco',
      fTime: 'Data del blocco',
      fAttester: 'Attestatore',
      fStatus: 'Stato',
      fSignatures: 'Firme dei validatori',
      fAnchors: 'Ancore esterne',
      active: 'attiva (al blocco {h}, {t})',
      revokedShort: 'revocata dal blocco {h}',
      signatures: '{n} sul blocco, dichiarate dal nodo e non verificate da questa pagina',
      noAnchors: 'nessuna ancora per questo blocco, per ora (il nodo ancora i blocchi a finestre)',
      anchorWindow: 'finestra di blocchi {a}–{b}',
      bitcoin: 'Bitcoin, blocco {h} (OpenTimestamps, {c})',
      bitcoinPending: 'Bitcoin: in attesa di conferma (OpenTimestamps, {c})',
      tsa: 'Marca temporale RFC 3161 del {t} ({u})',
      tsaUnknown: 'Marca temporale RFC 3161 ({u})',
      hashing: 'Calcolo l’impronta… {p}%',
      fileMatch: 'Il file è identico all’originale attestato',
      fileMatchSub: '{n}: la sua impronta {a} è quella del QR.',
      fileDiffer: 'Il file NON è l’originale attestato',
      fileDifferSub: '{n}: la sua impronta è {d}. Basta un byte diverso per cambiarla.',
      fileError: 'Non riesco a leggere il file.',
      fileNoSubtle: 'Questo browser non calcola {a} fuori da una pagina sicura (https).',
      cmdFile: '<documento>'
    },
    en: {
      loading: 'Loading the attestation from this node…',
      member: 'The digest in the QR belongs to this attestation',
      memberBatch: 'The digest in the QR belongs to the batch of this attestation',
      memberSub: 'The document with this digest was attested in block {h}, {t}.',
      notMember: 'The digest in the QR does NOT match this attestation',
      notMemberSub: 'The QR names a document this attestation does not cover. Do not trust this sheet without other checks.',
      noDigest: 'Attestation found, but the address names no document',
      noDigestSub: 'The document digest (d=) is missing: below are the facts of the attestation only.',
      batchNoPath: 'Attestation of a batch: the QR does not say which document',
      batchNoPathSub: 'The path in the batch (p=) is missing. Membership is checked with the evidence file of the document.',
      noFingerprint: 'This attestation carries no digest to compare with',
      noFingerprintSub: 'It is not a long-lived attestation: it does not say which function computed the hash.',
      badRef: 'The reference in the QR cannot be read',
      badRefSub: 'The address has a malformed parameter (d=, a= or p=). Scan the QR again.',
      revoked: 'Warning: the attestation is REVOKED since block {h}.',
      notFound: 'This node does not know the attestation.',
      rate: 'Too many requests from this address: try again in a minute.',
      unavailable: 'This node cannot build the evidence file right now.',
      netError: 'The node cannot be reached. Check the connection and try again.',
      fNetwork: 'Network',
      fAttestation: 'Attestation',
      fDocument: 'Document digest ({a})',
      fBlock: 'Block',
      fTime: 'Block time',
      fAttester: 'Attester',
      fStatus: 'Status',
      fSignatures: 'Validator signatures',
      fAnchors: 'External anchors',
      active: 'active (as of block {h}, {t})',
      revokedShort: 'revoked since block {h}',
      signatures: '{n} on the block, as stated by the node, not verified by this page',
      noAnchors: 'none for this block yet (the node anchors blocks in windows)',
      anchorWindow: 'window of blocks {a}–{b}',
      bitcoin: 'Bitcoin, block {h} (OpenTimestamps, {c})',
      bitcoinPending: 'Bitcoin: waiting for confirmation (OpenTimestamps, {c})',
      tsa: 'RFC 3161 time-stamp of {t} ({u})',
      tsaUnknown: 'RFC 3161 time-stamp ({u})',
      hashing: 'Computing the digest… {p}%',
      fileMatch: 'The file is identical to the attested original',
      fileMatchSub: '{n}: its {a} digest is the one in the QR.',
      fileDiffer: 'The file is NOT the attested original',
      fileDifferSub: '{n}: its digest is {d}. One different byte is enough to change it.',
      fileError: 'The file cannot be read.',
      fileNoSubtle: 'This browser does not compute {a} outside a secure page (https).',
      cmdFile: '<document>'
    }
  };

  var doc = document;
  var html = doc.documentElement;
  var state = { ref: null, summary: null, verdict: 'loading', error: null, file: null };

  function $(id) {
    return doc.getElementById(id);
  }

  function t(key, values) {
    var lang = html.lang === 'en' ? 'en' : 'it';
    var text = TEXT[lang][key] || key;
    Object.keys(values || {}).forEach(function (name) {
      text = text.split('{' + name + '}').join(String(values[name]));
    });
    return text;
  }

  function setText(id, text) {
    var el = $(id);
    if (el) {
      el.textContent = text;
    }
  }

  function setKind(el, kind) {
    el.className = el.className.replace(/\s*is-\w+/g, '') + ' is-' + kind;
  }

  function host(url) {
    var m = /^[a-z]+:\/\/([^/:]+)/i.exec(String(url));
    return m ? m[1] : String(url);
  }

  function addFact(list, label, value, mono) {
    var dt = doc.createElement('dt'), dd = doc.createElement('dd');
    dt.textContent = label;
    if (Array.isArray(value)) {
      value.forEach(function (line) {
        var div = doc.createElement('div');
        div.textContent = line;
        dd.appendChild(div);
      });
    } else {
      dd.textContent = value;
    }
    if (mono) {
      dd.className = 'mono';
    }
    list.appendChild(dt);
    list.appendChild(dd);
  }

  function renderVerdict() {
    var card = $('verdict'), s = state.summary, v = state.verdict;
    var kind = 'wait', title, sub = '';
    if (v === 'loading') {
      title = t('loading');
    } else if (v === 'error') {
      kind = 'bad';
      title = t(state.error);
    } else if (v === 'badRef') {
      kind = 'bad';
      title = t('badRef');
      sub = t('badRefSub');
    } else if (v === 'member') {
      kind = 'ok';
      title = t(s.isBatch ? 'memberBatch' : 'member');
      sub = t('memberSub', { h: s.blockHeight, t: api.utc(s.blockSeconds) });
    } else if (v === 'notMember') {
      kind = 'bad';
      title = t('notMember');
      sub = t('notMemberSub');
    } else {
      kind = 'warn';
      title = t(v);
      sub = t(v + 'Sub');
    }
    setKind(card, kind);
    setText('verdict-title', title);
    setText('verdict-sub', sub);
    var revoked = $('revoked');
    if (s && s.status === 'revoked') {
      revoked.hidden = false;
      revoked.textContent = t('revoked', { h: s.revokedAt });
    } else {
      revoked.hidden = true;
    }
  }

  function renderFacts() {
    var list = $('facts'), s = state.summary, ref = state.ref;
    while (list.firstChild) {
      list.removeChild(list.firstChild);
    }
    $('facts-card').hidden = !s;
    if (!s) {
      return;
    }
    addFact(list, t('fNetwork'), s.chainId);
    addFact(list, t('fAttestation'), s.attestationId, true);
    if (ref.digest) {
      addFact(list, t('fDocument', { a: ref.alg }), api.toHex(ref.digest), true);
    }
    addFact(list, t('fBlock'), String(s.blockHeight));
    addFact(list, t('fTime'), api.utc(s.blockSeconds));
    addFact(list, t('fAttester'), s.attester, true);
    addFact(
      list,
      t('fStatus'),
      s.status === 'revoked'
        ? t('revokedShort', { h: s.revokedAt })
        : t('active', { h: s.stateHeight, t: api.utc(s.stateSeconds) })
    );
    addFact(list, t('fSignatures'), t('signatures', { n: s.signatures }));
    var lines = [];
    if (!s.anchors) {
      lines.push(t('noAnchors'));
    } else {
      lines.push(t('anchorWindow', { a: s.anchors.firstHeight, b: s.anchors.lastHeight }));
      s.anchors.ots.forEach(function (o) {
        if (o.bitcoin.length) {
          o.bitcoin.forEach(function (h) {
            lines.push(t('bitcoin', { h: h, c: host(o.calendar) }));
          });
        } else {
          lines.push(t('bitcoinPending', { c: host(o.calendar) }));
        }
      });
      s.anchors.tsa.forEach(function (a) {
        lines.push(
          a.genTime === null
            ? t('tsaUnknown', { u: host(a.url) })
            : t('tsa', { t: api.utc(a.genTime), u: host(a.url) })
        );
      });
    }
    addFact(list, t('fAnchors'), lines);
  }

  function renderFile() {
    var card = $('file-card'), out = $('file-result'), f = state.file;
    card.hidden = !(state.ref && state.ref.digest);
    if (!f) {
      out.hidden = true;
      return;
    }
    out.hidden = false;
    var kind = 'wait', title, sub = '';
    if (f.status === 'hashing') {
      title = t('hashing', { p: f.percent });
    } else if (f.status === 'error') {
      kind = 'bad';
      title = t(f.error, { a: state.ref.alg });
    } else if (f.status === 'match') {
      kind = 'ok';
      title = t('fileMatch');
      sub = t('fileMatchSub', { n: f.name, a: state.ref.alg });
    } else {
      kind = 'bad';
      title = t('fileDiffer');
      sub = t('fileDifferSub', { n: f.name, d: f.digest });
    }
    setKind(out, kind);
    setText('file-title', title);
    setText('file-sub', sub);
  }

  var BROWSER_VERIFIERS = {
    'viper-testnet-7': {
      it: 'https://agwswebconsulting.it/it/viper-pq-chain/verifica/',
      en: 'https://agwswebconsulting.it/en/viper-pq-chain/verify/'
    }
  };

  function renderCommands() {
    var ref = state.ref;
    if (!ref || !ref.id) {
      return;
    }
    var link = $('evidence-link');
    link.href = '/v1/evidence/' + ref.id;
    link.setAttribute('download', ref.id + '.evidence.json');
    // The page that runs the whole verifier (signatures, state proof) in
    // the browser, for the networks that have one. It is not this node's.
    var verifier = state.summary && BROWSER_VERIFIERS[state.summary.chainId];
    if (verifier) {
      $('browser-verify-it').href = verifier.it + '#id=' + ref.id;
      $('browser-verify-en').href = verifier.en + '#id=' + ref.id;
      $('browser-verify').hidden = false;
    }
    var file = t('cmdFile');
    var url = location.origin + location.pathname + location.search;
    setText(
      'cmd-check',
      'pqcd print check \'' + url + '\' --evidence ' + ref.id + '.evidence.json' +
        (ref.digest ? ' --file ' + file : '')
    );
    var single = state.summary && !state.summary.isBatch && state.summary.fingerprintAlg;
    setText(
      'cmd-verify',
      'pqcd evidence verify ' + ref.id + '.evidence.json' + (single ? ' --file ' + file : '')
    );
  }

  function render() {
    if (html.getAttribute('data-view') === 'ok' && state.ref && state.ref.id) {
      renderVerdict();
      renderFacts();
      renderFile();
      renderCommands();
    }
    var toggle = $('lang-toggle');
    if (toggle) {
      toggle.textContent = html.lang === 'en' ? 'Italiano' : 'English';
    }
  }

  function hashFile(file, alg, progress) {
    if (alg === 'sha3-384' || alg === 'sha3-512') {
      var hasher = new Sha3(alg === 'sha3-384' ? 384 : 512);
      var CHUNK = 4 * 1024 * 1024, offset = 0;
      var next = function () {
        if (offset >= file.size) {
          return Promise.resolve(hasher.digest());
        }
        return file.slice(offset, offset + CHUNK).arrayBuffer().then(function (buffer) {
          hasher.update(new Uint8Array(buffer));
          offset += CHUNK;
          progress(Math.min(100, Math.floor((offset / Math.max(1, file.size)) * 100)));
          // Let the browser paint between two pieces.
          return new Promise(function (resolve) {
            setTimeout(resolve, 0);
          }).then(next);
        });
      };
      return next();
    }
    if (!(root.crypto && root.crypto.subtle)) {
      return Promise.reject(new Error('fileNoSubtle'));
    }
    return file.arrayBuffer().then(function (buffer) {
      return root.crypto.subtle.digest(alg === 'sha-384' ? 'SHA-384' : 'SHA-512', buffer);
    }).then(function (digest) {
      return new Uint8Array(digest);
    });
  }

  function checkFile(file) {
    if (!file || !state.ref || !state.ref.digest) {
      return;
    }
    var ticket = {};
    state.fileTicket = ticket;
    state.file = { status: 'hashing', percent: 0, name: file.name };
    renderFile();
    hashFile(file, state.ref.alg, function (percent) {
      if (state.fileTicket === ticket) {
        state.file.percent = percent;
        renderFile();
      }
    }).then(function (digest) {
      if (state.fileTicket !== ticket) {
        return;
      }
      var hex = api.toHex(digest);
      state.file = {
        status: hex === api.toHex(state.ref.digest) ? 'match' : 'differ',
        name: file.name,
        digest: hex
      };
      renderFile();
    }).catch(function (err) {
      if (state.fileTicket !== ticket) {
        return;
      }
      state.file = {
        status: 'error',
        error: err && err.message === 'fileNoSubtle' ? 'fileNoSubtle' : 'fileError'
      };
      renderFile();
    });
  }

  function wireFile() {
    var zone = $('drop'), input = $('file-input');
    input.addEventListener('change', function () {
      checkFile(input.files && input.files[0]);
    });
    ['dragenter', 'dragover'].forEach(function (name) {
      zone.addEventListener(name, function (event) {
        event.preventDefault();
        zone.classList.add('is-over');
      });
    });
    ['dragleave', 'drop'].forEach(function (name) {
      zone.addEventListener(name, function (event) {
        event.preventDefault();
        zone.classList.remove('is-over');
      });
    });
    zone.addEventListener('drop', function (event) {
      var files = event.dataTransfer && event.dataTransfer.files;
      checkFile(files && files[0]);
    });
    // A file dropped beside the zone must not replace the page.
    ['dragover', 'drop'].forEach(function (name) {
      root.addEventListener(name, function (event) {
        event.preventDefault();
      });
    });
  }

  function load() {
    var ref = state.ref;
    fetch('/v1/evidence/' + ref.id, { headers: { Accept: 'application/json' }, cache: 'no-store' })
      .then(function (response) {
        if (!response.ok) {
          var key = response.status === 404 ? 'notFound'
            : response.status === 429 ? 'rate'
            : response.status === 503 ? 'unavailable' : 'netError';
          throw new Error(key);
        }
        return response.json();
      })
      .then(function (evidence) {
        if (String(evidence.attestation_id).toLowerCase() !== ref.id) {
          throw new Error('netError');
        }
        state.summary = api.summarize(evidence);
        state.verdict = ref.error
          ? 'badRef'
          : api.membership(ref, evidence.state.attestation.record);
        render();
      })
      .catch(function (err) {
        state.verdict = 'error';
        state.error = err && TEXT.it[err.message] ? err.message : 'netError';
        render();
      });
  }

  function start() {
    var toggle = $('lang-toggle');
    if (toggle) {
      toggle.hidden = false;
      toggle.addEventListener('click', function () {
        html.lang = html.lang === 'en' ? 'it' : 'en';
        render();
      });
    }
    if (html.getAttribute('data-view') !== 'ok') {
      render();
      return;
    }
    state.ref = api.parseReference(location.pathname, location.search);
    if (!state.ref.id) {
      return;
    }
    wireFile();
    render();
    load();
  }

  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);

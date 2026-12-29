// SPDX-License-Identifier: BUSL-1.1
// The block explorer a node serves at GET /explorer (ADR-102).
// It reads the public API of the node that serves it (/v1/*, same origin),
// builds the page with DOM nodes and textContent only, loads nothing else.
"use strict";
(function () {
  var it = /^it\b/i.test(navigator.language || "");
  var T = it ? {
    search: "Altezza, transazione, conto o attestazione", go: "Cerca",
    loading: "Caricamento…", height: "Altezza", rules: "Versione regole", validators: "Validatori",
    baseFee: "Commissione base", epoch: "Epoca", protected: "Modalità protetta", on: "attiva", off: "spenta",
    latestBlocks: "Ultimi blocchi", latestTxs: "Ultime transazioni", block: "Blocco", tx: "Transazione",
    txs: "Transazioni", time: "Ora", proposer: "Proponente", signatures: "Firme", type: "Tipo",
    sender: "Mittente", status: "Stato", hash: "Hash", account: "Conto", balance: "Saldo",
    nonce: "Nonce", keys: "Chiavi", attestation: "Attestazione", attestations: "Attestazioni",
    fee: "Commissione", tip: "Mancia", alg: "Algoritmo", payload: "Contenuto (CBOR)",
    signature: "Firma", bytes: "byte", prev: "Blocco precedente", next: "Blocco successivo",
    stateRoot: "Radice dello stato", txRoot: "Radice delle transazioni", size: "Dimensione",
    round: "Round", validator: "Validatore", bond: "Cauzione", release: "Release dichiarata",
    releaseOk: "valida", releaseBad: "non valida", registered: "Registrato al blocco",
    notFound: "Non trovato", badQuery: "Scrivi un'altezza o un identificativo di 64 caratteri esadecimali.",
    more: "Altre", issuer: "Emittente", subject: "Soggetto", issued: "Emessa al blocco",
    revoked: "Revocata al blocco", schema: "Schema", payloadHash: "Impronta del contenuto",
    verify: "Pagina di verifica", proposals: "Proposte di governance", none: "nessuna",
    pending: "in attesa", noTxs: "Nessuna transazione.", chain: "Rete", ago: "fa", secs: "s",
    index: "Posizione", foot: "Dati letti da questo nodo (/v1). Rete di prova con un solo gestore: monete senza valore.",
    rpcDocs: "API", sigAlg: "Algoritmo di firma", inBlock: "Nel blocco", expires: "Scade al blocco",
    proposal: "Proposta", votes: "Voti", pendingTx: "Transazione in attesa", recipient: "Destinatario", amount: "Importo", content: "Contenuto"
  } : {
    search: "Height, transaction, account or attestation", go: "Search",
    loading: "Loading…", height: "Height", rules: "Rules version", validators: "Validators",
    baseFee: "Base fee", epoch: "Epoch", protected: "Protected mode", on: "active", off: "off",
    latestBlocks: "Latest blocks", latestTxs: "Latest transactions", block: "Block", tx: "Transaction",
    txs: "Transactions", time: "Time", proposer: "Proposer", signatures: "Signatures", type: "Type",
    sender: "Sender", status: "Status", hash: "Hash", account: "Account", balance: "Balance",
    nonce: "Nonce", keys: "Keys", attestation: "Attestation", attestations: "Attestations",
    fee: "Fee", tip: "Tip", alg: "Algorithm", payload: "Payload (CBOR)",
    signature: "Signature", bytes: "bytes", prev: "Previous block", next: "Next block",
    stateRoot: "State root", txRoot: "Transaction root", size: "Size",
    round: "Round", validator: "Validator", bond: "Bond", release: "Declared release",
    releaseOk: "valid", releaseBad: "not valid", registered: "Registered at block",
    notFound: "Not found", badQuery: "Type a height or an identifier of 64 hex characters.",
    more: "More", issuer: "Issuer", subject: "Subject", issued: "Issued at block",
    revoked: "Revoked at block", schema: "Schema", payloadHash: "Payload hash",
    verify: "Verification page", proposals: "Governance proposals", none: "none",
    pending: "pending", noTxs: "No transactions.", chain: "Network", ago: "ago", secs: "s",
    index: "Index", foot: "Data read from this node (/v1). Test network with a single operator: coins without value.",
    rpcDocs: "API", sigAlg: "Signature algorithm", inBlock: "In block", expires: "Expires at block",
    proposal: "Proposal", votes: "Votes", pendingTx: "Pending transaction", recipient: "Recipient", amount: "Amount", content: "Content"
  };
  document.documentElement.lang = it ? "it" : "en";

  var main = document.getElementById("main");
  var stats = document.getElementById("stats");
  var HEX64 = /^[0-9a-f]{64}$/;
  var status = null;
  var names = {};

  // ── helpers ────────────────────────────────────────────────────────────
  function h(tag, cls, kids) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    (kids || []).forEach(function (k) {
      if (k === null || k === undefined) return;
      e.appendChild(typeof k === "object" ? k : document.createTextNode(String(k)));
    });
    return e;
  }
  function link(href, text, cls) {
    var a = h("a", cls, [text]);
    a.href = href;
    return a;
  }
  function short(x) { x = String(x); return x.length > 20 ? x.slice(0, 10) + "…" + x.slice(-6) : x; }
  function who(addr) {
    var a = link("#/account/" + addr, names[addr] || short(addr), "mono");
    a.title = addr;
    return a;
  }
  function blockLink(n) { return link("#/block/" + n, String(n)); }
  function txLink(x) { var a = link("#/tx/" + x, short(x), "mono"); a.title = x; return a; }
  function attLink(x) { var a = link("#/attestation/" + x, short(x), "mono"); a.title = x; return a; }
  // Names of the registry ids (`pqc_crypto::alg::AlgId`, GET /v1/algorithms).
  var ALG = { 1: "ML-DSA-44", 2: "ML-DSA-65", 3: "ML-DSA-87", 16: "FN-DSA-512", 32: "SLH-DSA-SHA2-128s",
    33: "SLH-DSA-SHAKE-192s", 34: "SLH-DSA-SHAKE-256s", 35: "SLH-DSA-SHAKE-128s",
    48: "ML-DSA-65 + ECDSA P-384", 256: "ML-KEM-768" };
  var ALG_NAME = { MlDsa44: 1, MlDsa65: 2, MlDsa87: 3, FnDsaPadded512: 16, SlhDsaSha2128s: 32,
    SlhDsaShake192s: 33, SlhDsaShake256s: 34, SlhDsaShake128s: 35, MlDsa65EcdsaP384: 48 };
  function alg(id) {
    if (typeof id === "string" && ALG_NAME[id] !== undefined) id = ALG_NAME[id];
    if (typeof id === "string" && !/^\d+$/.test(id)) return id;
    return ALG[Number(id)] ? ALG[Number(id)] + " (" + id + ")" : String(id);
  }
  // A small CBOR reader for transaction payloads (RFC 8949: integers, byte and
  // text strings, arrays, maps, bignum tags, simple values). Values come back
  // as numbers, BigInt, hex strings, strings, arrays and [key, value] lists.
  function cbor(hex) {
    var b = [], i = 0;
    for (var k = 0; k + 1 < hex.length; k += 2) b.push(parseInt(hex.substr(k, 2), 16));
    function arg(info) {
      if (info < 24) return info;
      var n = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
      if (n < 0 || i + n > b.length) throw new Error("cbor");
      var v = BigInt(0);
      for (var j = 0; j < n; j++) v = v * BigInt(256) + BigInt(b[i++]);
      return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
    }
    function bytes(len) {
      if (i + len > b.length) throw new Error("cbor");
      var out = "";
      for (var j = 0; j < len; j++) out += (b[i + j] < 16 ? "0" : "") + b[i + j].toString(16);
      i += len;
      return out;
    }
    function item(depth) {
      if (depth > 16 || i >= b.length) throw new Error("cbor");
      var first = b[i++], major = first >> 5, info = first & 31, n, out, j;
      if (major === 0) return arg(info);
      if (major === 1) { n = arg(info); return typeof n === "bigint" ? -BigInt(1) - n : -1 - n; }
      if (major === 2) return { hex: bytes(Number(arg(info))) };
      if (major === 3) {
        var hx = bytes(Number(arg(info))), txt = "";
        try { txt = decodeURIComponent(hx.replace(/(..)/g, "%$1")); } catch (e) { txt = hx; }
        return txt;
      }
      if (major === 4) { n = Number(arg(info)); out = []; for (j = 0; j < n; j++) out.push(item(depth + 1)); return out; }
      if (major === 5) { n = Number(arg(info)); out = { map: [] }; for (j = 0; j < n; j++) out.map.push([item(depth + 1), item(depth + 1)]); return out; }
      if (major === 6) {
        var t = arg(info), v = item(depth + 1);
        if ((t === 2 || t === 3) && v && v.hex !== undefined) {
          var big = v.hex ? BigInt("0x" + v.hex) : BigInt(0);
          return t === 2 ? big : -BigInt(1) - big;
        }
        return v;
      }
      if (info === 20) return false;
      if (info === 21) return true;
      return null;
    }
    var v = item(0);
    if (i !== b.length) throw new Error("cbor");
    return v;
  }
  function cborNode(v) {
    if (v && v.hex !== undefined) return v.hex.length === 64 ? who(v.hex) : mono(v.hex || "—");
    if (v && v.map) return kv(v.map.map(function (e) { return [String(e[0] && e[0].hex !== undefined ? e[0].hex : e[0]), cborNode(e[1])]; }));
    if (Array.isArray(v)) return h("div", null, v.map(function (x) { return h("div", null, [cborNode(x)]); }));
    return String(v);
  }
  // What the transaction does, when the payload is a known shape.
  function payloadRows(t) {
    if (!t.op_payload) return [];
    var v;
    try { v = cbor(t.op_payload); } catch (e) { return []; }
    if (t.op_type === "TokenTransfer" && v && v.map) {
      var to = null, amount = null;
      v.map.forEach(function (e) { if (e[0] === 1) to = e[1]; if (e[0] === 2) amount = e[1]; });
      return [[T.recipient, to && to.hex ? who(to.hex) : null], [T.amount, amount === null ? null : venom(String(amount))]];
    }
    return [[T.content, cborNode(v)]];
  }
  function mono(x) { return h("span", "mono", [x]); }
  function tag(text, kind) { return h("span", "tag" + (kind ? " " + kind : ""), [text]); }
  function venom(v) {
    if (v === null || v === undefined) return "—";
    var s = String(v).replace(/\B(?=(\d{3})+(?!\d))/g, it ? "." : ",");
    return s + " venom";
  }
  function when(ts) {
    if (!ts) return "—";
    var d = new Date(Number(ts) * 1000);
    var ago = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    var rel = ago < 120 ? ago + " " + T.secs : ago < 7200 ? Math.round(ago / 60) + " min" : Math.round(ago / 3600) + " h";
    if (ago < 86400) return d.toLocaleTimeString(it ? "it-IT" : "en-GB") + " · " + rel + " " + T.ago;
    return d.toLocaleString(it ? "it-IT" : "en-GB") + " · " + rel + " " + T.ago;
  }
  function card(title, kids) { return h("section", "card", [title ? h("h2", null, [title]) : null].concat(kids)); }
  function kv(rows) {
    var dl = h("dl", "kv");
    rows.forEach(function (r) {
      if (!r) return;
      dl.appendChild(h("dt", null, [r[0]]));
      dl.appendChild(h("dd", null, [r[1] === null || r[1] === undefined ? "—" : r[1]]));
    });
    return dl;
  }
  function table(head, rows) {
    var t = h("table");
    t.appendChild(h("thead", null, [h("tr", null, head.map(function (x) { return h("th", null, [x]); }))]));
    t.appendChild(h("tbody", null, rows.map(function (r) {
      return h("tr", null, r.map(function (c, i) {
        // The name of the column, for the phone layout.
        var td = h("td", null, [h("span", null, [c])]);
        td.setAttribute("data-l", head[i]);
        return td;
      }));
    })));
    return t;
  }
  function show(nodes) {
    main.textContent = "";
    nodes.forEach(function (n) { main.appendChild(n); });
  }
  function fail(msg) {
    var p = h("p", "error", [msg]);
    p.setAttribute("role", "alert");
    show([p]);
  }
  function get(path) {
    return fetch(path, { headers: { accept: "application/json" }, cache: "no-store" }).then(function (r) {
      if (r.status === 404) return null;
      if (!r.ok) return r.text().then(function (t) { throw new Error(r.status + " " + t.slice(0, 200)); });
      return r.json();
    });
  }
  function data(x) { return x && x.data !== undefined ? x.data : x; }

  // ── header numbers ─────────────────────────────────────────────────────
  function stat(label, value, cls) { return h("div", "stat", [h("small", null, [label]), h("b", cls || null, [value])]); }
  function refreshStats() {
    return Promise.all([get("/v1/status"), get("/v1/validators")]).then(function (res) {
      status = res[0];
      var vals = data(res[1]) || [];
      vals.forEach(function (v) { if (v.node_id) names[v.address] = v.node_id; });
      var active = vals.filter(function (v) { return v.status === "active"; }).length;
      var pm = status.protected_mode && status.protected_mode.active;
      stats.textContent = "";
      [stat(T.chain, status.chain_id, "small"), stat(T.height, link("#/block/" + status.height, String(status.height))),
       stat(T.rules, "v" + status.rules_version), stat(T.validators, active + " / " + vals.length),
       stat(T.baseFee, venom(status.base_fee)), stat(T.epoch, status.epoch_number),
       stat(T.protected, pm ? tag(T.on, "warn") : tag(T.off, "ok"))].forEach(function (s) { stats.appendChild(s); });
      return vals;
    });
  }

  // ── views ──────────────────────────────────────────────────────────────
  function home() {
    return refreshStats().then(function (vals) {
      var top = status.height, heights = [];
      for (var i = 0; i < 12 && top - i >= 0; i++) heights.push(top - i);
      return Promise.all([Promise.all(heights.map(function (n) { return get("/v1/blocks/" + n); })),
                          get("/v1/txs?limit=12"), get("/v1/governance/proposals")]).then(function (r) {
        var blocks = r[0].filter(Boolean);
        var txs = data(r[1]) || [];
        var props = data(r[2]) || [];
        show([
          h("div", "cols", [
            card(T.latestBlocks, [table([T.height, T.time, T.proposer, T.txs, T.signatures], blocks.map(function (b) {
              return [blockLink(b.height), when(b.timestamp), who(b.proposer), b.tx_count, (b.commit_signatures || []).length];
            }))]),
            card(T.latestTxs, [txs.length ? table([T.hash, T.type, T.sender, T.block], txs.map(function (t) {
              return [txLink(t.tx_hash), t.op_type || t.msg_type, who(t.sender), blockLink(t.block_height)];
            })) : h("p", "muted", [T.noTxs]), link("#/txs", T.more + " →")])
          ]),
          validatorsCard(vals),
          card(T.proposals, [props.length ? table(["#", T.status], props.map(function (p) {
            return [link("#/proposal/" + p.proposal_id, String(p.proposal_id)), String(p.status)];
          })) : h("p", "muted", [T.none])])
        ]);
      });
    });
  }

  function validatorsCard(vals) {
    return card(T.validators, [table([T.validator, T.status, T.bond, T.release, T.registered], vals.map(function (v) {
      return [h("span", null, [who(v.address), h("span", "muted mono", [" " + short(v.address)])]),
              tag(v.status, v.status === "active" ? "ok" : "warn"), venom(v.self_bond),
              v.release_attestation_id ? h("span", null, [attLink(v.release_attestation_id), " ",
                tag(v.release_valid ? T.releaseOk : T.releaseBad, v.release_valid ? "ok" : "bad")]) : "—",
              v.registered_height === undefined ? "—" : blockLink(v.registered_height)];
    }))]);
  }

  function block(n) {
    return get("/v1/blocks/" + n).then(function (b) {
      if (!b) return fail(T.notFound + ": " + T.block + " " + n);
      var nav = h("p", "pager", [b.height > 0 ? link("#/block/" + (b.height - 1), "← " + T.prev) : null, " ",
        status && b.height < status.height ? link("#/block/" + (b.height + 1), T.next + " →") : null]);
      show([
        card(T.block + " " + b.height, [kv([
          [T.hash, mono(b.block_hash)], [T.time, when(b.timestamp)], [T.proposer, who(b.proposer)],
          [T.rules, "v" + b.rules_version], [T.size, b.bytes_used + " " + T.bytes],
          [T.prev, b.height > 0 ? link("#/block/" + (b.height - 1), short(b.prev_hash), "mono") : mono(b.prev_hash)],
          [T.stateRoot, mono(b.state_root)], [T.txRoot, mono(b.tx_root)]
        ]), nav]),
        card(T.txs + " (" + b.tx_count + ")", [(b.tx_hashes || []).length ?
          table(["#", T.hash], b.tx_hashes.map(function (x, i) { return [i, txLink(x)]; })) : h("p", "muted", [T.noTxs])]),
        card(T.signatures + " (" + (b.commit_signatures || []).length + ")", [table([T.validator, T.round, T.sigAlg, T.size],
          (b.commit_signatures || []).map(function (s) {
            return [who(s.validator), s.round, alg(s.sig_alg_id), (s.signature_bytes || "—") + " " + T.bytes];
          }))])
      ]);
    });
  }

  function tx(x) {
    return get("/v1/txs/" + x).then(function (t) {
      if (!t) return false;
      var st = t.status || (t.block_height !== undefined && t.block_height !== null ? "finalized" : T.pending);
      show([card(T.tx, [kv([
        [T.hash, mono(x)], [T.status, tag(st, st === "finalized" ? "ok" : "warn")],
        [T.inBlock, t.block_height === undefined || t.block_height === null ? "—" : blockLink(t.block_height)],
        [T.type, t.op_type], [T.sender, who(t.sender)], [T.nonce, t.nonce],
        [T.fee, venom(t.fee_venom)], [T.tip, venom(t.fee_tip)], [T.alg, alg(t.alg_id)],
      ].concat(payloadRows(t)).concat([
        [T.payload, t.op_payload ? mono(t.op_payload) : null],
        [T.signature, t.signature ? (t.signature.length / 2) + " " + T.bytes : null]
      ]))])]);
      return true;
    });
  }

  function account(a) {
    return Promise.all([get("/v1/accounts/" + a), get("/v1/txs?sender=" + a + "&limit=20"),
                        get("/v1/accounts/" + a + "/attestations")]).then(function (r) {
      var acc = r[0], txs = data(r[1]) || [], atts = data(r[2]) || [];
      if (!acc && !txs.length) return false;
      acc = acc || {};
      var keys = acc.key_list || [];
      show([
        card(T.account + (names[a] ? " — " + names[a] : ""), [kv([
          [T.account, mono(a)], [T.balance, venom(acc.balance)], [T.nonce, acc.nonce],
          [T.keys, keys.length ? keys.map(function (k) { return alg(k.alg_id) + " · v" + k.key_version; }).join(", ") : "—"],
          [T.pendingTx, acc.tx_pending ? tag(T.pending, "warn") : T.none]
        ])]),
        card(T.txs, [txs.length ? table([T.hash, T.type, T.block, T.status], txs.map(function (t) {
          return [txLink(t.tx_hash), t.op_type || t.msg_type, blockLink(t.block_height), t.status];
        })) : h("p", "muted", [T.noTxs])]),
        card(T.attestations, [atts.length ? table([T.attestation, T.block], atts.map(function (t) {
          return [attLink(t.attestation_id), blockLink(t.anchor_height)];
        })) : h("p", "muted", [T.none])])
      ]);
      return true;
    });
  }

  function attestation(id) {
    return get("/v1/attestations/" + id).then(function (t) {
      if (!t) return false;
      show([card(T.attestation, [kv([
        [T.attestation, mono(t.attestation_id)], [T.type, t.attestation_type],
        [T.issuer, who(t.issuer)], [T.subject, mono(t.subject)],
        [T.issued, t.issued_at_height === undefined || t.issued_at_height === null ? null : blockLink(t.issued_at_height)],
        [T.revoked, t.revoked_at_height === null || t.revoked_at_height === undefined ? T.none : blockLink(t.revoked_at_height)],
        [T.expires, t.expires_at_height === null || t.expires_at_height === undefined ? T.none : String(t.expires_at_height)],
        [T.schema, mono(t.schema_id)], [T.payloadHash, mono(t.payload_hash)],
        [T.verify, link("/v/" + t.attestation_id, "/v/" + short(t.attestation_id))]
      ])])]);
      return true;
    });
  }

  function txList(cursor) {
    return get("/v1/txs?limit=50" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "")).then(function (r) {
      var txs = data(r) || [];
      var next = r && r.meta && r.meta.pagination && r.meta.pagination.next_cursor;
      show([card(T.txs, [table([T.hash, T.type, T.sender, T.block, T.status], txs.map(function (t) {
        return [txLink(t.tx_hash), t.op_type || t.msg_type, who(t.sender), blockLink(t.block_height), t.status];
      })), next ? h("p", "pager", [link("#/txs/" + encodeURIComponent(next), T.more + " →")]) : null])]);
    });
  }

  function proposal(id) {
    return Promise.all([get("/v1/governance/proposals/" + id), get("/v1/governance/proposals/" + id + "/votes")]).then(function (r) {
      if (!r[0]) return fail(T.notFound);
      var p = data(r[0]), votes = data(r[1]) || [];
      var rows = Object.keys(p).map(function (k) {
        var v = p[k];
        return [k, typeof v === "object" && v !== null ? mono(JSON.stringify(v)) : String(v)];
      });
      show([card(T.proposal + " " + id, [kv(rows)]),
            card(T.votes, [votes.length ? table([T.validator, ""], votes.map(function (v) {
              return [who(v.voter || v.validator || ""), String(v.vote !== undefined ? v.vote : v.choice)];
            })) : h("p", "muted", [T.none])])]);
    });
  }

  // ── search and routing ─────────────────────────────────────────────────
  function search(q) {
    q = q.trim().toLowerCase().replace(/^0x/, "");
    if (/^\d+$/.test(q)) { location.hash = "#/block/" + q; return; }
    if (!HEX64.test(q)) { fail(T.badQuery); return; }
    show([h("p", "muted", [T.loading])]);
    tx(q).then(function (ok) {
      if (ok) { history.replaceState(null, "", "#/tx/" + q); return; }
      return attestation(q).then(function (ok2) {
        if (ok2) { history.replaceState(null, "", "#/attestation/" + q); return; }
        return account(q).then(function (ok3) {
          if (ok3) history.replaceState(null, "", "#/account/" + q);
          else fail(T.notFound + ": " + q);
        });
      });
    }).catch(function (e) { fail(String(e.message || e)); });
  }

  // The home follows the chain: a `block` event of the real-time API (ADR-103)
  // redraws it, at most once every 5 s; without EventSource, or when the
  // stream fails, it falls back to a redraw every 15 s.
  var timer = null, stream = null, lastDraw = 0, pending = null;
  function stopLive() {
    clearInterval(timer); timer = null;
    clearTimeout(pending); pending = null;
    if (stream) { stream.close(); stream = null; }
  }
  function poll() {
    if (!timer) timer = setInterval(function () { if (!document.hidden) home(); }, 15000);
  }
  function redraw() {
    if (pending || document.hidden) return;
    var wait = Math.max(0, 5000 - (Date.now() - lastDraw));
    pending = setTimeout(function () {
      pending = null; lastDraw = Date.now();
      home().catch(function () {});
    }, wait);
  }
  function live() {
    lastDraw = Date.now();
    if (typeof EventSource !== "function") { poll(); return; }
    stream = new EventSource("/v1/events?types=block");
    stream.addEventListener("block", redraw);
    stream.onerror = function () {
      if (stream && stream.readyState === EventSource.CLOSED) { stream = null; poll(); }
    };
  }
  function route() {
    stopLive();
    var parts = location.hash.replace(/^#\/?/, "").split("/");
    var view = parts[0] || "", arg = decodeURIComponent(parts.slice(1).join("/"));
    var p;
    if (view === "") {
      p = home();
      live();
    } else if (view === "block" && /^\d+$/.test(arg)) p = block(Number(arg));
    else if (view === "tx" && HEX64.test(arg)) p = tx(arg).then(function (ok) { if (!ok) fail(T.notFound + ": " + arg); });
    else if (view === "account" && HEX64.test(arg)) p = account(arg).then(function (ok) { if (!ok) fail(T.notFound + ": " + arg); });
    else if (view === "attestation" && HEX64.test(arg)) p = attestation(arg).then(function (ok) { if (!ok) fail(T.notFound + ": " + arg); });
    else if (view === "txs") p = txList(arg);
    else if (view === "validators") p = refreshStats().then(function (v) { show([validatorsCard(v)]); });
    else if (view === "proposal" && /^\d+$/.test(arg)) p = proposal(arg);
    else { fail(T.notFound); return; }
    p.catch(function (e) { fail(String(e.message || e)); });
    window.scrollTo(0, 0);
  }

  document.getElementById("q").placeholder = T.search;
  document.getElementById("q").setAttribute("aria-label", T.search);
  document.getElementById("go").textContent = T.go;
  document.getElementById("loading").textContent = T.loading;
  var api = document.getElementById("api");
  api.textContent = T.rpcDocs;
  document.getElementById("foot").insertBefore(h("p", null, [T.foot]), api);
  document.getElementById("search").addEventListener("submit", function (ev) {
    ev.preventDefault();
    search(document.getElementById("q").value);
  });
  window.addEventListener("hashchange", route);
  (status ? Promise.resolve() : refreshStats()).catch(function () {}).then(route);
})();

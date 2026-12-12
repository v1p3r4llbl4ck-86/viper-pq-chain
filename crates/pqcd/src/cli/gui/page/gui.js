'use strict';
/* The page of `pqcd gui`. It asks the program that served it (same origin,
   loopback) and shows what it answers; it computes nothing about a seal by
   itself. Text is in Italian and in English: both are in the page, the
   style shows one. */
(function () {
  var doc = document;
  var $ = function (id) { return doc.getElementById(id); };
  var SVG = 'http://www.w3.org/2000/svg';
  var ICONS = {
    ok: ['M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6z', 'M9 12l2 2 4-4'],
    bad: ['M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6z', 'M9.5 9.5l5 5', 'M14.5 9.5l-5 5'],
    warn: ['M12 4l9 16H3z', 'M12 10v4', 'M12 17v.5'],
    download: ['M12 4v11', 'M7 11l5 5 5-5', 'M5 20h14']
  };
  /* The key of this session: in the fragment of the address the program
     printed, which is never sent anywhere. Kept for this tab only, and taken
     out of the address bar. */
  var TOKEN = (function () {
    var token = null;
    var match = /(?:^#|&)t=([0-9a-f]+)/.exec(location.hash);
    try {
      if (match) {
        token = match[1];
        sessionStorage.setItem('viper-gui-token', token);
        history.replaceState(null, '', location.pathname);
      } else {
        token = sessionStorage.getItem('viper-gui-token');
      }
    } catch (e) { /* storage switched off: the token lives as long as the page */ }
    return token;
  })();
  var NO_KEY = { code: 'refused',
    it: 'Questa scheda non ha la chiave della sessione. Apri l\'indirizzo che il programma ha scritto all\'avvio (comincia con http://127.0.0.1 e contiene #t=).',
    en: 'This tab does not hold the key of the session. Open the address the program printed when it started (it begins with http://127.0.0.1 and contains #t=).' };
  var statusError = null;
  var status = null;
  var seal = { files: [], job: null, busy: false };
  var verify = { file: null, evidence: null };
  var renew = { scan: null };

  // ── Small tools ─────────────────────────────────────────────────────────
  function add(parent, children) {
    for (var i = 0; i < children.length; i++) {
      var child = children[i];
      if (child === null || child === undefined || child === false) { continue; }
      if (Array.isArray(child)) { add(parent, child); continue; }
      parent.appendChild(typeof child === 'string' ? doc.createTextNode(child) : child);
    }
    return parent;
  }
  function h(tag, attrs) {
    var el = doc.createElement(tag);
    for (var key in (attrs || {})) {
      if (key === 'class') { el.className = attrs[key]; }
      else if (key === 'text') { el.textContent = attrs[key]; }
      else { el.setAttribute(key, attrs[key]); }
    }
    return add(el, Array.prototype.slice.call(arguments, 2));
  }
  /* The same sentence in the two languages. */
  function bi(it, en) {
    var frag = doc.createDocumentFragment();
    frag.appendChild(h('span', { lang: 'it', text: it }));
    frag.appendChild(h('span', { lang: 'en', text: en }));
    return frag;
  }
  function icon(name) {
    var svg = doc.createElementNS(SVG, 'svg');
    var attrs = { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8',
      'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', width: '20', height: '20' };
    for (var key in attrs) { svg.setAttribute(key, attrs[key]); }
    ICONS[name].forEach(function (d) {
      var path = doc.createElementNS(SVG, 'path');
      path.setAttribute('d', d);
      svg.appendChild(path);
    });
    return svg;
  }
  function clear(el) { while (el.firstChild) { el.removeChild(el.firstChild); } return el; }
  function show(el, on) { el.hidden = !on; }
  function spinner() { return h('span', { class: 'spinner', 'aria-hidden': 'true' }); }
  function group(text) { return String(text).replace(/\B(?=(\d{3})+(?!\d))/g, ' '); }
  function shortHex(text) {
    text = String(text || '');
    return text.length > 24 ? text.slice(0, 12) + '…' + text.slice(-8) : text;
  }
  function sizeText(bytes) {
    if (bytes < 1024) { return bytes + ' B'; }
    if (bytes < 1048576) { return (bytes / 1024).toFixed(1) + ' KiB'; }
    return (bytes / 1048576).toFixed(1) + ' MiB';
  }
  function utc(seconds) {
    var date = new Date(seconds * 1000);
    return isNaN(date.getTime()) ? String(seconds) : date.toISOString().replace('T', ' ').replace('.000Z', ' UTC');
  }
  var GENERIC = {
    code: 'failed',
    it: 'Il programma non ha risposto. Controlla che «pqcd gui» sia ancora in esecuzione.',
    en: 'The program did not answer. Check that "pqcd gui" is still running.'
  };
  function errorBox(error) {
    error = error && error.it ? error : GENERIC;
    var box = h('div', { class: 'error', role: 'alert' }, bi(error.it, error.en));
    if (error.detail) {
      box.appendChild(h('details', null,
        h('summary', null, bi('Dettaglio tecnico', 'Technical detail')),
        h('pre', { text: error.detail })));
    }
    return box;
  }
  function note(it, en) { return h('div', { class: 'note' }, bi(it, en)); }

  /* One request to the program. Rejects with the error object it answered. */
  function api(method, path, body) {
    var options = { method: method, credentials: 'omit', cache: 'no-store',
      headers: { 'Authorization': 'Bearer ' + TOKEN } };
    if (body !== undefined) {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    return fetch(path, options).then(function (response) {
      return response.json().then(function (json) {
        if (!response.ok) { throw (json && json.error) || GENERIC; }
        return json;
      }, function () { throw GENERIC; });
    }, function () { throw GENERIC; });
  }

  /* Send a file. It is written to a private folder of the program on this
     computer; nothing leaves the computer. */
  function upload(file, onProgress) {
    return new Promise(function (resolve, reject) {
      if (status && file.size > status.max_upload_bytes) {
        var mib = Math.floor(status.max_upload_bytes / 1048576);
        reject({ code: 'too_large',
          it: 'Il file è più grande del limite di ' + mib + ' MiB di questo programma.',
          en: 'The file is larger than the ' + mib + ' MiB limit of this program.' });
        return;
      }
      var xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/upload?name=' + encodeURIComponent(file.name));
      xhr.setRequestHeader('Authorization', 'Bearer ' + TOKEN);
      xhr.responseType = 'json';
      xhr.upload.onprogress = function (event) {
        if (event.lengthComputable && onProgress) { onProgress(event.loaded / event.total); }
      };
      xhr.onload = function () {
        var json = xhr.response;
        if (xhr.status >= 200 && xhr.status < 300 && json) { resolve(json); }
        else { reject((json && json.error) || GENERIC); }
      };
      xhr.onerror = function () { reject(GENERIC); };
      xhr.send(file);
    });
  }

  function download(url, fallback, messageBox) {
    return fetch(url, { credentials: 'omit', cache: 'no-store',
      headers: { 'Authorization': 'Bearer ' + TOKEN } }).then(function (response) {
      if (!response.ok) {
        return response.json().then(function (json) { throw (json && json.error) || GENERIC; },
          function () { throw GENERIC; });
      }
      var name = fallback;
      var header = response.headers.get('Content-Disposition') || '';
      var match = /filename="([^"]+)"/.exec(header);
      if (match) { name = match[1]; }
      return response.blob().then(function (blob) {
        var link = h('a', { href: URL.createObjectURL(blob), download: name });
        doc.body.appendChild(link);
        link.click();
        setTimeout(function () { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
      });
    }).catch(function (error) {
      if (messageBox) { clear(messageBox).appendChild(errorBox(error)); }
    });
  }
  function downloadButton(url, name, it, en, messageBox) {
    var button = h('button', { type: 'button' }, icon('download'), bi(it, en));
    button.addEventListener('click', function () {
      button.disabled = true;
      download(url, name, messageBox).then(function () { button.disabled = false; });
    });
    return button;
  }

  function dropZone(zone, input, onFiles) {
    input.addEventListener('change', function () {
      if (input.files && input.files.length) { onFiles(input.files); }
      input.value = '';
    });
    ['dragenter', 'dragover'].forEach(function (name) {
      zone.addEventListener(name, function (event) { event.preventDefault(); zone.classList.add('is-over'); });
    });
    ['dragleave', 'drop'].forEach(function (name) {
      zone.addEventListener(name, function (event) { event.preventDefault(); zone.classList.remove('is-over'); });
    });
    zone.addEventListener('drop', function (event) {
      var files = event.dataTransfer && event.dataTransfer.files;
      if (files && files.length) { onFiles(files); }
    });
  }

  // ── Language and tabs ───────────────────────────────────────────────────
  function setLang(lang) {
    doc.documentElement.lang = lang;
    $('lang-toggle').textContent = lang === 'it' ? 'English' : 'Italiano';
    try { localStorage.setItem('viper-gui-lang', lang); } catch (e) { /* private mode */ }
  }
  function initLang() {
    var saved = null;
    try { saved = localStorage.getItem('viper-gui-lang'); } catch (e) { /* private mode */ }
    setLang(saved === 'it' || saved === 'en' ? saved : (doc.documentElement.lang === 'en' ? 'en' : 'it'));
    $('lang-toggle').addEventListener('click', function () {
      setLang(doc.documentElement.lang === 'it' ? 'en' : 'it');
    });
  }
  // The tabs as a screen reader and a keyboard expect them (WAI-ARIA tabs
  // pattern): one stop of the Tab key for the whole list, the arrows, Home
  // and End move between the tabs and open the one they land on.
  function initTabs() {
    var buttons = Array.prototype.slice.call(doc.querySelectorAll('.tabs button'));
    function select(button, focus) {
      buttons.forEach(function (other) {
        var on = other === button;
        other.setAttribute('aria-selected', on ? 'true' : 'false');
        other.tabIndex = on ? 0 : -1;
        show($('tab-' + other.getAttribute('data-tab')), on);
      });
      if (focus) { button.focus(); }
    }
    buttons.forEach(function (button, index) {
      button.setAttribute('aria-controls', 'tab-' + button.getAttribute('data-tab'));
      button.tabIndex = button.getAttribute('aria-selected') === 'true' ? 0 : -1;
      button.addEventListener('click', function () { select(button, false); });
      button.addEventListener('keydown', function (event) {
        var to = null;
        if (event.key === 'ArrowRight') { to = (index + 1) % buttons.length; }
        else if (event.key === 'ArrowLeft') { to = (index + buttons.length - 1) % buttons.length; }
        else if (event.key === 'Home') { to = 0; }
        else if (event.key === 'End') { to = buttons.length - 1; }
        if (to === null) { return; }
        event.preventDefault();
        select(buttons[to], true);
      });
    });
  }

  // ── Status line ─────────────────────────────────────────────────────────
  function item(kind, children) {
    return h('div', { class: 'item' }, h('span', { class: 'dot ' + kind }), h('span', null, children));
  }
  function renderStatus() {
    var box = clear($('status'));
    var s = status;
    if (!s) { box.appendChild(errorBox(statusError || GENERIC)); return; }
    $('version').textContent = 'pqcd ' + s.version;
    var test = s.network ? bi(' (rete di prova: le monete non hanno valore)', ' (test network: its coins have no value)') : null;
    box.appendChild(item(s.network ? 'is-ok' : '', [bi('Rete: ', 'Network: '), s.network || '—', test]));
    if (!s.node) {
      box.appendChild(item('is-warn', bi('Nessun nodo: si può verificare con il file della prova, non sigillare',
        'No node: verifying with an evidence file works, sealing does not')));
    } else if (!s.node.reachable) {
      box.appendChild(item('is-bad', bi('Il nodo non risponde', 'The node does not answer')));
    } else if (!s.node.same_network) {
      box.appendChild(item('is-bad', bi('Il nodo è di un\'altra rete (' + s.node.network + ')',
        'The node is on another network (' + s.node.network + ')')));
    } else {
      box.appendChild(item('is-ok', bi('Nodo raggiungibile, blocco ' + group(s.node.height),
        'Node reachable, block ' + group(s.node.height))));
    }
    var w = s.wallet;
    if (!w) {
      box.appendChild(item('is-warn', bi('Nessun portafoglio: si può verificare, non sigillare',
        'No wallet: verifying works, sealing does not')));
      return;
    }
    box.appendChild(item('is-ok', [bi('Portafoglio: ', 'Wallet: '),
      h('span', { class: 'mono', title: w.address, text: shortHex(w.address_bech32 || w.address) })]));
    if (w.on_chain === true) {
      box.appendChild(item('is-ok', bi('Saldo: ' + group(w.balance) + ' venom (monete di prova)',
        'Balance: ' + group(w.balance) + ' venom (test coins)')));
      if (w.second_signature === 'missing') {
        box.appendChild(item('is-warn', bi('Seconda firma da attivare (lo si fa al primo sigillo)',
          'Second signature to be switched on (done at the first seal)')));
      } else if (w.second_signature === 'pending') {
        box.appendChild(item('is-warn', bi('Seconda firma attiva dal blocco ' + group(w.second_signature_from_height),
          'Second signature active from block ' + group(w.second_signature_from_height))));
      }
    } else if (w.on_chain === false) {
      box.appendChild(item('is-warn', bi('Il portafoglio non ha ancora un conto sulla rete',
        'The wallet has no account on the network yet')));
    }
    if (s.faucet && s.node && s.node.reachable) {
      var button = h('button', { type: 'button' }, bi('Chiedi monete di prova', 'Ask for test coins'));
      button.addEventListener('click', function () { askFaucet(button, box); });
      box.appendChild(button);
    }
  }
  function loadStatus() {
    if (!TOKEN) { status = null; statusError = NO_KEY; renderStatus(); return Promise.resolve(null); }
    return api('GET', '/api/status').then(function (json) { status = json; renderStatus(); return json; },
      function (error) {
        status = null;
        statusError = error && error.code === 'refused' ? NO_KEY : GENERIC;
        renderStatus();
        return null;
      });
  }
  function askFaucet(button, box) {
    button.disabled = true;
    clear(button).appendChild(spinner());
    button.appendChild(bi('Attendo il distributore…', 'Waiting for the faucet…'));
    return api('POST', '/api/wallet/faucet').then(function () { return loadStatus(); }, function (error) {
      loadStatus().then(function () { $('status').appendChild(errorBox(error)); });
      void box;
    });
  }

  // ── Seal ────────────────────────────────────────────────────────────────
  function renderSealList() {
    var list = clear($('seal-list'));
    seal.files.forEach(function (file, index) {
      var remove = h('button', { type: 'button', 'aria-label': 'remove' }, bi('Togli', 'Remove'));
      remove.addEventListener('click', function () {
        if (seal.busy) { return; }
        seal.files.splice(index, 1);
        resetSealSteps();
        renderSealList();
      });
      list.appendChild(h('li', null,
        h('strong', { text: file.name }),
        h('span', { class: 'muted', text: sizeText(file.size) }),
        h('span', { class: 'mono muted', title: file.digest, text: 'SHA3-384 ' + shortHex(file.digest) }),
        remove));
    });
    $('seal-price').disabled = seal.files.length === 0 || seal.busy;
    show($('seal-reset'), seal.files.length > 0);
  }
  function resetSealSteps() {
    seal.job = null;
    show($('seal-cost'), false);
    show($('seal-help'), false);
    show($('seal-progress'), false);
    show($('seal-result'), false);
    clear($('seal-message'));
    clear($('seal-cost-message'));
    $('seal-pass').value = '';
  }
  function addSealFiles(files) {
    if (seal.busy) { return; }
    resetSealSteps();
    var queue = Array.prototype.slice.call(files);
    var message = $('seal-message');
    seal.busy = true;
    renderSealList();
    function next() {
      var file = queue.shift();
      if (!file) { seal.busy = false; clear(message); renderSealList(); return; }
      clear(message).appendChild(h('p', null, spinner(), bi('Leggo ' + file.name + '…', 'Reading ' + file.name + '…')));
      upload(file).then(function (json) {
        var twin = seal.files.some(function (other) { return other.digest === json.digest; });
        if (twin) {
          seal.busy = false;
          clear(message).appendChild(note('«' + file.name + '» ha lo stesso contenuto di un file già scelto: non è stato aggiunto.',
            '"' + file.name + '" has the same content as a file already chosen: it was not added.'));
          renderSealList();
          return;
        }
        seal.files.push(json);
        renderSealList();
        next();
      }, function (error) {
        seal.busy = false;
        clear(message).appendChild(errorBox(error));
        renderSealList();
      });
    }
    next();
  }
  /* What stands between this wallet and a seal, with the button that removes it. */
  function sealHelp(error) {
    var box = clear($('seal-help'));
    var message = h('div');
    if (error.code === 'needs_key') {
      var pass = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
      var button = h('button', { type: 'button', class: 'primary' }, bi('Attiva la seconda firma', 'Switch on the second signature'));
      button.addEventListener('click', function () {
        var typed = pass.value;
        pass.value = '';
        button.disabled = true;
        clear(message).appendChild(h('p', null, spinner(), bi('Invio la richiesta alla rete…', 'Sending the request to the network…')));
        api('POST', '/api/wallet/prepare', { passphrase: typed }).then(function () {
          typed = '';
          waitForKey(message, 0);
        }, function (failure) {
          typed = '';
          button.disabled = false;
          clear(message).appendChild(errorBox(failure));
        });
      });
      add(box, [
        h('h2', null, bi('Prima volta: attiva la seconda firma', 'First time: switch on the second signature')),
        h('p', null, bi('Ogni sigillo porta due firme di due famiglie diverse, così resta valido anche se un giorno una delle due venisse rotta. La seconda va registrata sulla rete una volta sola; costa poche monete di prova.',
          'Every seal carries two signatures of two different families, so it holds even if one of them were broken one day. The second has to be registered on the network once; it costs a few test coins.')),
        h('label', { class: 'field' }, bi('Frase segreta del portafoglio', 'Passphrase of the wallet'), pass),
        h('div', { class: 'row' }, button), message]);
    } else if (error.code === 'no_account') {
      add(box, [
        h('h2', null, bi('Servono le monete di prova', 'Test coins are needed')),
        h('p', null, bi(error.it, error.en))]);
      if (status && status.faucet) {
        var ask = h('button', { type: 'button', class: 'primary' }, bi('Chiedi monete di prova', 'Ask for test coins'));
        ask.addEventListener('click', function () {
          ask.disabled = true;
          clear(message).appendChild(h('p', null, spinner(), bi('Attendo il distributore (può servire un minuto)…', 'Waiting for the faucet (it may take a minute)…')));
          api('POST', '/api/wallet/faucet').then(function () {
            loadStatus();
            show(box, false);
            price();
          }, function (failure) {
            ask.disabled = false;
            clear(message).appendChild(errorBox(failure));
          });
        });
        add(box, [h('div', { class: 'row' }, ask), message]);
      }
    } else {
      return false;
    }
    show(box, true);
    return true;
  }
  function waitForKey(message, tries) {
    clear(message).appendChild(h('p', null, spinner(), bi('Richiesta accettata. Attendo che la rete la renda attiva (qualche blocco)…',
      'Request accepted. Waiting for the network to make it active (a few blocks)…')));
    loadStatus().then(function (json) {
      var state = json && json.wallet && json.wallet.second_signature;
      if (state === 'active') {
        show($('seal-help'), false);
        price();
      } else if (tries > 150) {
        clear(message).appendChild(note('La rete non ha ancora attivato la seconda firma. Riprova tra qualche minuto con «Calcola il costo».',
          'The network has not made the second signature active yet. Try again in a few minutes with "Work out the cost".'));
      } else {
        setTimeout(function () { waitForKey(message, tries + 1); }, 2000);
      }
    });
  }
  function price() {
    if (seal.busy || seal.files.length === 0) { return; }
    resetSealSteps();
    seal.busy = true;
    renderSealList();
    var message = clear($('seal-message'));
    message.appendChild(h('p', null, spinner(), bi('Preparo il sigillo e chiedo il costo alla rete…', 'Preparing the seal and asking the network for the cost…')));
    var ids = seal.files.map(function (file) { return file.id; });
    api('POST', '/api/seal/prepare', { files: ids }).then(function (json) {
      seal.busy = false;
      seal.job = json;
      clear(message);
      renderSealList();
      var text = clear($('seal-cost-text'));
      var count = json.documents.length;
      text.appendChild(h('p', null, bi(
        (count === 1 ? 'Sigillare questo documento' : 'Sigillare questi ' + count + ' documenti con un solo sigillo') +
          ' costa ' + group(json.fee) + ' venom. Hai ' + group(json.balance) + ' venom.',
        (count === 1 ? 'Sealing this document' : 'Sealing these ' + count + ' documents with one seal') +
          ' costs ' + group(json.fee) + ' venom. You have ' + group(json.balance) + ' venom.')));
      text.appendChild(h('p', { class: 'muted' }, bi('I venom su «' + json.network + '» sono monete di prova: non hanno valore e non si comprano.',
        'Venom on "' + json.network + '" are test coins: they have no value and cannot be bought.')));
      text.appendChild(h('p', { class: 'muted' }, bi('Un sigillo non si cancella: resta scritto sulla rete. Nel sigillo c\'è l\'impronta del file, non il file.',
        'A seal cannot be deleted: it stays written on the network. The seal holds the fingerprint of the file, not the file.')));
      if (!json.enough) {
        text.appendChild(note('Le monete di prova non bastano: chiedine altre dal riquadro in alto.',
          'There are not enough test coins: ask for more from the box at the top.'));
      }
      show($('seal-cost'), true);
      $('seal-pass').focus();
    }, function (error) {
      seal.busy = false;
      clear(message);
      renderSealList();
      if (!sealHelp(error)) { message.appendChild(errorBox(error)); }
    });
  }
  function confirmSeal() {
    if (!seal.job || seal.busy) { return; }
    var pass = $('seal-pass');
    var typed = pass.value;
    pass.value = '';
    var message = clear($('seal-cost-message'));
    if (!typed) {
      message.appendChild(note('Scrivi la frase segreta del portafoglio.', 'Type the passphrase of the wallet.'));
      return;
    }
    seal.busy = true;
    $('seal-confirm').disabled = true;
    message.appendChild(h('p', null, spinner(), bi('Firmo due volte e invio alla rete (qualche secondo)…', 'Signing twice and sending to the network (a few seconds)…')));
    api('POST', '/api/seal/confirm', { job: seal.job.job, passphrase: typed }).then(function (json) {
      typed = '';
      $('seal-confirm').disabled = false;
      show($('seal-cost'), false);
      clear(message);
      pollSeal(json.attestation_id, Date.now());
    }, function (error) {
      typed = '';
      seal.busy = false;
      $('seal-confirm').disabled = false;
      clear(message).appendChild(errorBox(error));
      renderSealList();
    });
  }
  function pollSeal(id, started) {
    var box = clear($('seal-progress'));
    show(box, true);
    var line = h('p');
    add(box, [h('h2', null, bi('3. In corso', '3. Under way')), line,
      h('p', { class: 'muted mono', text: id })]);
    var limit = ((status && status.wait_secs) || 120) * 1000 * 2;
    function step() {
      api('POST', '/api/seal/result', { job: seal.job.job }).then(function (json) {
        if (json.state === 'done') {
          seal.busy = false;
          show(box, false);
          renderSealResult(json);
          renderSealList();
          loadStatus();
          return;
        }
        clear(line).appendChild(spinner());
        line.appendChild(json.state === 'waiting'
          ? bi('Firmato e inviato. Attendo che la rete lo scriva in un blocco…', 'Signed and sent. Waiting for the network to write it into a block…')
          : bi('È in un blocco. Scarico la prova e la controllo…', 'It is in a block. Fetching the evidence and checking it…'));
        if (Date.now() - started > limit) {
          seal.busy = false;
          clear(line).appendChild(note('La rete non ha ancora confermato. Il sigillo è stato inviato: non rifarlo. Premi «Controlla di nuovo» tra poco.',
            'The network has not confirmed yet. The seal was sent: do not make it again. Press "Check again" shortly.'));
          if (json.detail) { box.appendChild(h('pre', { text: json.detail })); }
          var again = h('button', { type: 'button' }, bi('Controlla di nuovo', 'Check again'));
          again.addEventListener('click', function () { seal.busy = true; pollSeal(id, Date.now()); });
          box.appendChild(again);
          return;
        }
        setTimeout(step, 2000);
      }, function (error) {
        seal.busy = false;
        box.appendChild(errorBox(error));
        var again = h('button', { type: 'button' }, bi('Controlla di nuovo', 'Check again'));
        again.addEventListener('click', function () { seal.busy = true; pollSeal(id, Date.now()); });
        box.appendChild(again);
      });
    }
    step();
  }
  function provesCard() {
    return h('div', { class: 'card' },
      h('h2', null, bi('Che cosa prova un sigillo', 'What a seal proves')),
      h('ul', null,
        h('li', null, bi('che questi byte, esattamente questi, esistevano quando è stato fatto il blocco indicato;',
          'that these bytes, exactly these, existed when the block shown was made;')),
        h('li', null, bi('che la chiave di questo portafoglio ha firmato per loro, con due firme post-quantistiche (ML-DSA e SLH-DSA).',
          'that the key of this wallet signed for them, with two post-quantum signatures (ML-DSA and SLH-DSA).'))),
      h('h2', null, bi('Che cosa non prova', 'What it does not prove')),
      h('ul', null,
        h('li', null, bi('chi è la persona dietro la chiave: sulla rete c\'è un indirizzo, non un\'identità;',
          'who the person behind the key is: the network holds an address, not an identity;')),
        h('li', null, bi('che il contenuto sia vero, né che il documento abbia valore legale: non è una firma qualificata né una marca temporale qualificata;',
          'that the content is true, or that the document has legal value: it is neither a qualified signature nor a qualified time-stamp;')),
        h('li', null, bi('nulla su una copia stampata: un foglio con il QR può essere una fotocopia.',
          'anything about a printed copy: a sheet with the QR may be a photocopy.'))),
      h('p', { class: 'muted' }, bi('Questa è una rete di prova gestita da un solo operatore: può fermarsi. Conserva il file della prova insieme al documento: si controlla anche senza la rete.',
        'This is a test network run by one operator: it can stop. Keep the evidence file with the document: it can be checked without the network too.')));
  }
  function renderSealResult(json) {
    var box = clear($('seal-result'));
    var base = '/api/seal/' + seal.job.job + '/';
    box.appendChild(h('div', { class: 'verdict is-ok' }, icon('ok'),
      h('div', null,
        h('strong', null, bi(json.documents.length === 1 ? 'Documento sigillato' : json.documents.length + ' documenti sigillati',
          json.documents.length === 1 ? 'Document sealed' : json.documents.length + ' documents sealed')),
        h('p', null, bi('Blocco ' + group(json.height) + ' di ' + json.network + ', ' + json.time_utc,
          'Block ' + group(json.height) + ' of ' + json.network + ', ' + json.time_utc)))));
    if (json.anchor_unverified) {
      box.appendChild(note('Questa versione non conosce la rete «' + json.network + '»: la prova è stata controllata solo contro quello che essa stessa dichiara.',
        'This version does not know the network "' + json.network + '": the evidence was checked only against what it states itself.'));
    }
    var card = h('div', { class: 'card' },
      h('h2', null, bi('Che cosa conservare', 'What to keep')),
      h('p', { class: 'muted' }, bi('Per ogni documento scarica il file della prova e tienilo accanto al documento. Una copia è già in ' + json.kept_in + '.',
        'For each document download the evidence file and keep it beside the document. A copy is already in ' + json.kept_in + '.')),
      h('dl', null, h('dt', null, bi('Identificativo del sigillo', 'Identifier of the seal')),
        h('dd', { class: 'mono', text: json.attestation_id })));
    json.documents.forEach(function (d) {
      var message = h('div');
      var row = h('div', { class: 'row' },
        downloadButton(base + d.index + '/evidence', d.name + '.evidence.json', 'File della prova', 'Evidence file', message));
      if (status && status.qr_available) {
        if (d.pdf) {
          row.appendChild(downloadButton(base + d.index + '/stamped.pdf', 'qr.pdf', 'PDF con il QR', 'PDF with the QR', message));
        }
        row.appendChild(downloadButton(base + d.index + '/qr.svg', 'qr.svg', 'QR (SVG)', 'QR (SVG)', message));
        row.appendChild(downloadButton(base + d.index + '/qr.png', 'qr.png', 'QR (PNG)', 'QR (PNG)', message));
      }
      card.appendChild(h('div', { class: 'doc' },
        h('div', { class: 'name', text: d.name }),
        h('div', { class: 'mono muted', text: 'SHA3-384 ' + d.digest }),
        row, message));
    });
    if (!(status && status.qr_available)) {
      card.appendChild(note('Il QR non è disponibile: questa versione non conosce la pagina di verifica di questa rete (si indica all\'avvio con «--base-url»).',
        'The QR is not available: this version does not know the verification page of this network (given at start with "--base-url").'));
    } else {
      card.appendChild(h('p', { class: 'muted' }, bi('Il PDF con il QR è una copia da stampare: il file sigillato resta l\'originale, senza QR.',
        'The PDF with the QR is a copy to print: the sealed file remains the original, without the QR.')));
    }
    box.appendChild(card);
    box.appendChild(provesCard());
    show(box, true);
  }

  // ── Verify ──────────────────────────────────────────────────────────────
  function pickVerify(which, files) {
    var file = files[0];
    var label = $(which === 'file' ? 'verify-file-label' : 'verify-evidence-label');
    var message = clear($('verify-message'));
    show($('verify-result'), false);
    clear(label).appendChild(spinner());
    label.appendChild(doc.createTextNode(file.name));
    upload(file).then(function (json) {
      verify[which] = json;
      clear(label).appendChild(h('strong', { text: json.name }));
      label.appendChild(h('span', { class: 'muted', text: ' ' + sizeText(json.size) }));
      $('verify-go').disabled = !verify.file;
    }, function (error) {
      verify[which] = null;
      clear(label).appendChild(bi('Scegli il file', 'Choose the file'));
      message.appendChild(errorBox(error));
      $('verify-go').disabled = !verify.file;
    });
  }
  function fact(list, it, en, value, mono) {
    if (value === null || value === undefined || value === '') { return; }
    list.appendChild(h('dt', null, bi(it, en)));
    list.appendChild(mono ? h('dd', { class: 'mono', text: String(value) }) : h('dd', null, value));
  }
  function renderVerify(json) {
    var box = clear($('verify-result'));
    var name = json.document.name;
    if (json.verdict === 'unknown') {
      box.appendChild(h('div', { class: 'verdict is-warn' }, icon('warn'), h('div', null,
        h('strong', null, bi('Nessuna prova trovata per questo file', 'No evidence found for this file')),
        h('p', null, bi('Tra le prove conservate su questo computer nessuna parla di «' + name + '». Non vuol dire che il file sia falso: aggiungi il file della prova, oppure l\'identificativo del sigillo o l\'indirizzo del QR, e verifica di nuovo.',
          'None of the evidence kept on this computer is about "' + name + '". That does not mean the file is false: add its evidence file, or the identifier of the seal or the address of the QR, and verify again.')))));
    } else if (json.verdict === 'fail') {
      var kind = json.failure.kind;
      var title, text;
      if (kind === 'document') {
        title = bi('NON è il file sigillato', 'This is NOT the sealed file');
        text = bi('«' + name + '» non corrisponde alla prova: almeno un byte è diverso da quello che è stato sigillato. Può essere un\'altra versione del documento, o un file modificato.',
          '"' + name + '" does not match the evidence: at least one byte differs from what was sealed. It may be another version of the document, or a file that was changed.');
      } else if (kind === 'not_evidence') {
        title = bi('Il secondo file non è una prova', 'The second file is not an evidence file');
        text = bi('Serve il file «.evidence.json» ricevuto insieme al documento.', 'The ".evidence.json" file that came with the document is needed.');
      } else {
        title = bi('La prova non regge', 'The evidence does not hold');
        text = bi('Il controllo della prova si è fermato: non dimostra nulla su questo file. Il dettaglio dice quale controllo non è passato.',
          'The check of the evidence stopped: it shows nothing about this file. The detail says which check did not pass.');
      }
      box.appendChild(h('div', { class: 'verdict is-bad' }, icon('bad'), h('div', null, h('strong', null, title), h('p', null, text))));
      box.appendChild(h('div', { class: 'card' },
        h('details', null, h('summary', null, bi('Dettaglio tecnico', 'Technical detail')),
          h('pre', { text: json.failure.detail + (json.lines ? '\n\n' + json.lines.join('\n') : '') })),
        h('dl', null, h('dt', null, bi('Impronta di questo file (SHA3-384)', 'Fingerprint of this file (SHA3-384)')),
          h('dd', { class: 'mono', text: json.document.digest }))));
    } else {
      renderVerifyOk(box, json);
    }
    show(box, true);
  }
  function renderVerifyOk(box, json) {
    var report = json.report;
    var name = json.document.name;
    var revoked = (report && report.attestation.status !== 'active') || (json.now && json.now.found && json.now.status && json.now.status !== 'active');
    box.appendChild(h('div', { class: 'verdict ' + (revoked ? 'is-warn' : 'is-ok') }, icon(revoked ? 'warn' : 'ok'), h('div', null,
      h('strong', null, revoked
        ? bi('È il file sigillato, ma il sigillo è stato revocato', 'It is the sealed file, but the seal was revoked')
        : bi('È esattamente il file che è stato sigillato', 'This is exactly the file that was sealed')),
      h('p', null, bi('«' + name + '» corrisponde byte per byte alla prova.', '"' + name + '" matches the evidence byte for byte.')))));
    if (json.anchor_unverified) {
      box.appendChild(note('Attenzione: questa versione non conosce la rete di questa prova e non le è stato dato il suo file di genesi. La prova è stata controllata solo contro i validatori che essa stessa dichiara, e chiunque può scrivere un file con validatori propri. Chiedi a chi ha installato il programma di avviarlo con «--genesis».',
        'Careful: this version does not know the network of this evidence and was not given its genesis file. The evidence was checked only against the validators it states itself, and anyone can write a file with validators of their own. Ask whoever installed the program to start it with "--genesis".'));
    }
    var card = h('div', { class: 'card' });
    if (report) {
      var list = h('dl');
      fact(list, 'Quando', 'When', bi('blocco ' + group(report.block.height) + ', ' + utc(report.block.timestamp_unix_seconds) + ' (l\'ora la dichiara chi ha prodotto il blocco)',
        'block ' + group(report.block.height) + ', ' + utc(report.block.timestamp_unix_seconds) + ' (the time is stated by whoever made the block)'));
      if (report.anchors && report.anchors.existed_before_unix) {
        fact(list, 'Esisteva di certo prima del', 'It certainly existed before', utc(report.anchors.existed_before_unix) + ' (' + (report.anchors.existed_before_source || '') + ')');
      }
      fact(list, 'Rete', 'Network', report.network.chain_id);
      fact(list, 'Chi ha sigillato (un indirizzo, non un nome)', 'Who sealed (an address, not a name)', report.attestation.attester, true);
      fact(list, 'Firme', 'Signatures', report.keys.map(function (key) { return key.algorithm; }).join(' + '));
      if (report.batch) {
        fact(list, 'Sigillo di gruppo', 'Group seal', bi('documento ' + (report.batch.document_index + 1) + ' di ' + report.batch.count,
          'document ' + (report.batch.document_index + 1) + ' of ' + report.batch.count));
      }
      fact(list, 'Stato alla data della prova', 'Status as of the evidence', bi(report.attestation.status === 'active' ? 'valido' : 'revocato', report.attestation.status === 'active' ? 'valid' : 'revoked'));
      if (json.now) {
        fact(list, 'Stato sulla rete adesso', 'Status on the network now', json.now.found
          ? bi(json.now.status === 'active' ? 'valido' : String(json.now.status), json.now.status === 'active' ? 'valid' : String(json.now.status))
          : bi('il nodo non lo conosce', 'the node does not know it'));
      }
      fact(list, 'Identificativo del sigillo', 'Identifier of the seal', report.attestation.attestation_id, true);
      fact(list, 'Controllato con', 'Checked with', json.source === 'evidence_file' ? bi('il file della prova, senza usare la rete', 'the evidence file, without the network')
        : json.source === 'node' ? bi('la prova chiesta al nodo e ricontrollata qui', 'the evidence asked of the node and checked again here')
          : bi('una prova conservata su questo computer', 'evidence kept on this computer'));
      card.appendChild(list);
      var limits = (report.warnings || []).concat(report.trust_limits || []);
      if (limits.length) {
        card.appendChild(h('details', null,
          h('summary', null, bi('Limiti dichiarati dal verificatore (in inglese)', 'Limits stated by the verifier')),
          h('ul', null, limits.map(function (text) { return h('li', { text: text }); }))));
      }
    } else if (json.lines) {
      card.appendChild(h('pre', { text: json.lines.join('\n') }));
    }
    box.appendChild(card);
    box.appendChild(provesCard());
  }
  function runVerify() {
    if (!verify.file) { return; }
    var message = clear($('verify-message'));
    show($('verify-result'), false);
    message.appendChild(h('p', null, spinner(), bi('Controllo…', 'Checking…')));
    $('verify-go').disabled = true;
    var body = { file: verify.file.id };
    if (verify.evidence) { body.evidence = verify.evidence.id; }
    var reference = $('verify-ref').value.trim();
    if (reference) { body.reference = reference; }
    api('POST', '/api/verify', body).then(function (json) {
      clear(message);
      $('verify-go').disabled = false;
      renderVerify(json);
    }, function (error) {
      clear(message).appendChild(errorBox(error));
      $('verify-go').disabled = false;
    });
  }

  // ── Renew ───────────────────────────────────────────────────────────────
  var CLASSES = {
    'eu-trusted-qualified': ['is-ok', 'Certificato qualificato di un prestatore negli elenchi di fiducia UE', 'Qualified certificate of a provider in the EU trusted lists'],
    'eu-trusted': ['is-ok', 'Prestatore negli elenchi di fiducia UE (certificato non qualificato)', 'Provider in the EU trusted lists (certificate not qualified)'],
    'chain-not-trusted': ['is-warn', 'Chi ha emesso il certificato non è negli elenchi di fiducia UE', 'The issuer of the certificate is not in the EU trusted lists'],
    'service-not-approved': ['is-warn', 'Il servizio del prestatore non era riconosciuto in quel momento', 'The service of the provider was not approved at that time'],
    'certificate-not-valid-at-time': ['is-warn', 'Il certificato non era valido in quel momento', 'The certificate was not valid at that time'],
    'revoked': ['is-bad', 'Il certificato era stato revocato', 'The certificate had been revoked'],
    'revocation-unchecked': ['is-warn', 'Negli elenchi, ma non è stato possibile controllare la revoca', 'In the lists, but revocation could not be checked'],
    'signature-invalid': ['is-bad', 'La firma non corrisponde al documento', 'The signature does not match the document'],
    'not-checked': ['', 'Non controllato', 'Not checked']
  };
  var CHECKS = {
    'verified': ['is-ok', 'la firma corrisponde al certificato nel file', 'the signature matches the certificate in the file'],
    'failed': ['is-bad', 'la firma NON corrisponde', 'the signature does NOT match'],
    'not-checked': ['', 'firma non controllata', 'signature not checked']
  };
  function tag(entry, fallback) {
    entry = entry || ['', fallback, fallback];
    return h('span', { class: 'tag ' + entry[0] }, bi(entry[1], entry[2]));
  }
  function renderScan(json) {
    renew.scan = json;
    var box = clear($('renew-result'));
    var card = h('div', { class: 'card' },
      h('h2', null, bi('Che cosa c\'è nella cartella', 'What is in the folder')),
      h('p', null, bi(json.documents + ' documenti, ' + json.signatures.length + ' firme trovate. Il pacchetto di rinnovo è stato scritto in:',
        json.documents + ' documents, ' + json.signatures.length + ' signatures found. The renewal package was written to:')),
      h('pre', { text: json.package }));
    if (json.signatures.length) {
      var table = h('table', null, h('thead', null, h('tr', null,
        h('th', null, bi('File', 'File')), h('th', null, bi('Firma', 'Signature')),
        h('th', null, bi('Firmatario', 'Signer')), h('th', null, bi('Giudizio', 'Assessment')))));
      var body = h('tbody');
      json.signatures.forEach(function (s) {
        var cell = h('td', null, tag(CHECKS[s.check], s.check));
        if (s.quantum_vulnerable) {
          cell.appendChild(h('div', null, tag(['is-warn', 'falsificabile da un futuro computer quantistico: è ciò da cui il rinnovo protegge',
            'forgeable by a future quantum computer: this is what the renewal protects from'])));
        }
        if (s.trust_class) {
          cell.appendChild(h('div', null, tag(CLASSES[s.trust_class], s.trust_class)));
          if (s.trust_detail) { cell.appendChild(h('div', { class: 'muted small', text: s.trust_detail })); }
        }
        body.appendChild(h('tr', null, h('td', { text: s.path }), h('td', { text: s.algorithm }),
          h('td', { text: s.signer || '—' }), cell));
      });
      table.appendChild(body);
      card.appendChild(table);
    }
    card.appendChild(h('p', { class: 'muted' }, json.eu_trust
      ? bi('Il giudizio dice dove sta il certificato del firmatario negli elenchi di fiducia UE alla data indicata. Non è un rapporto di validazione ai sensi di eIDAS.',
        'The assessment says where the signer certificate stands in the EU trusted lists at the time shown. It is not a validation report under eIDAS.')
      : bi('«La firma corrisponde» dice solo che firma e certificato dentro il file vanno d\'accordo: nulla su chi ha emesso il certificato. Per saperlo, esamina di nuovo con la ricerca negli elenchi UE in una cartella di destinazione nuova.',
        '"The signature matches" only says that signature and certificate inside the file agree: nothing about who issued the certificate. To know, examine again with the EU lists lookup into a new destination folder.')));
    box.appendChild(card);
    var pass = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
    var message = h('div');
    var button = h('button', { type: 'button', class: 'primary' }, bi('Sigilla il pacchetto', 'Seal the package'));
    button.addEventListener('click', function () {
      var typed = pass.value;
      pass.value = '';
      if (!typed) { clear(message).appendChild(note('Scrivi la frase segreta del portafoglio.', 'Type the passphrase of the wallet.')); return; }
      button.disabled = true;
      clear(message).appendChild(h('p', null, spinner(), bi('Firmo, invio e attendo il blocco e le prove (può servire qualche minuto)…', 'Signing, sending and waiting for the block and the evidence (it may take a few minutes)…')));
      api('POST', '/api/renew/anchor', { package: json.package, passphrase: typed }).then(function (done) {
        typed = '';
        clear(message).appendChild(h('div', { class: 'verdict is-ok' }, icon('ok'), h('div', null,
          h('strong', null, bi('Archivio rinnovato', 'Archive renewed')),
          h('p', null, bi('Blocco ' + group(done.height) + ' di ' + done.network + ', ' + done.time_utc + '. ' + done.evidence_written + ' file di prova scritti in ' + done.evidence_dir + '.',
            'Block ' + group(done.height) + ' of ' + done.network + ', ' + done.time_utc + '. ' + done.evidence_written + ' evidence files written to ' + done.evidence_dir + '.')),
          h('p', { class: 'mono', text: done.attestation_id }))));
        message.appendChild(h('p', { class: 'muted' }, bi('Conserva la cartella del pacchetto insieme ai documenti. Il rinnovo prova che i file esistevano così prima di questa data; non rende qualificate le firme che contengono e non ne prova la validità.',
          'Keep the package folder with the documents. The renewal proves that the files existed as they are before this date; it does not make the signatures in them qualified and does not prove their validity.')));
        loadStatus();
      }, function (error) {
        typed = '';
        button.disabled = false;
        clear(message).appendChild(errorBox(error));
      });
    });
    box.appendChild(h('div', { class: 'card' },
      h('h2', null, bi('Sigilla il pacchetto', 'Seal the package')),
      h('p', { class: 'muted' }, bi('Un solo sigillo copre tutti i file; per ognuno viene scritto un file di prova nel pacchetto.',
        'One seal covers all the files; an evidence file for each is written into the package.')),
      h('label', { class: 'field' }, bi('Frase segreta del portafoglio', 'Passphrase of the wallet'), pass),
      h('div', { class: 'row' }, button), message));
    show(box, true);
  }
  function runScan() {
    var folder = $('renew-folder').value.trim();
    var message = clear($('renew-message'));
    show($('renew-result'), false);
    if (!folder) { message.appendChild(note('Scrivi il percorso della cartella.', 'Type the path of the folder.')); return; }
    $('renew-scan').disabled = true;
    message.appendChild(h('p', null, spinner(), bi('Leggo i file e le firme…', 'Reading the files and the signatures…')));
    api('POST', '/api/renew/scan', { folder: folder, eu_trust: $('renew-eu').checked }).then(function (json) {
      clear(message);
      $('renew-scan').disabled = false;
      renderScan(json);
    }, function (error) {
      clear(message).appendChild(errorBox(error));
      $('renew-scan').disabled = false;
    });
  }

  // ── Start ───────────────────────────────────────────────────────────────
  initLang();
  initTabs();
  dropZone($('seal-drop'), $('seal-files'), addSealFiles);
  dropZone($('verify-drop'), $('verify-file'), function (files) { pickVerify('file', files); });
  dropZone($('verify-evidence-drop'), $('verify-evidence'), function (files) { pickVerify('evidence', files); });
  $('seal-price').addEventListener('click', price);
  $('seal-confirm').addEventListener('click', confirmSeal);
  $('seal-pass').addEventListener('keydown', function (event) { if (event.key === 'Enter') { confirmSeal(); } });
  $('seal-reset').addEventListener('click', function () {
    if (seal.busy) { return; }
    seal.files = [];
    resetSealSteps();
    renderSealList();
  });
  $('verify-go').addEventListener('click', runVerify);
  $('renew-scan').addEventListener('click', runScan);
  loadStatus();
  setInterval(function () { if (!doc.hidden) { loadStatus(); } }, 20000);
})();

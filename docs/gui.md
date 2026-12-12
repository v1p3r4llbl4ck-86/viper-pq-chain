# The graphical interface: `pqcd gui`

From v0.16.0. Decision: ADR-087. For people who seal and verify documents and do not use a
terminal. Italian first, [English below](#english).

---

## Italiano

### Che cos'è

`pqcd gui` apre una pagina nel browser di questo computer. Dalla pagina si fa quello che finora
si faceva solo con i comandi:

- **Sigilla**: scegli un PDF (o qualsiasi file), vedi quanto costa, confermi con la frase
  segreta del portafoglio. Quando la rete ha scritto il sigillo in un blocco scarichi il *file
  della prova*, il PDF con il QR da stampare e il QR come immagine.
- **Verifica**: scegli un file e, se ce l'hai, il suo file della prova. La pagina dice se è
  esattamente il file che è stato sigillato, oppure no.
- **Rinnova**: indichi una cartella di documenti firmati (PDF firmati, `.p7m`, marche
  temporali). Il programma elenca le firme che trova, dice in parole semplici come sono messe, e
  sigilla tutta la cartella con un solo sigillo.

In alto c'è una riga di stato: la rete, se il nodo risponde, l'indirizzo del portafoglio, il
saldo e il pulsante per chiedere monete di prova.

La pagina non è un sito. La serve il programma `pqcd` sul tuo computer, risponde solo a questo
computer (indirizzo `127.0.0.1`) e solo finché il programma è aperto. Non carica nulla da
Internet. **I tuoi file non lasciano il computer**: alla rete va solo la loro impronta, una
sequenza di numeri da cui il contenuto non si può ricavare.

### Come si avvia

Serve una volta sola l'aiuto di chi installa il programma:

1. installare `pqcd` (vedi il [README](../README.md));
2. creare il portafoglio: `pqcd wallet create --network viper-testnet-7`. Il programma chiede
   una frase segreta e mostra **24 parole da scrivere su carta**: sono l'unico modo di
   recuperare il portafoglio. Questo passo si fa nel terminale e non nella pagina, di proposito:
   le parole non devono passare dal browser;
3. avviare l'interfaccia: `pqcd gui`. Si apre il browser. Se non si apre, il programma scrive
   un indirizzo che comincia con `http://127.0.0.1:` da copiare nel browser.

Dal secondo giorno basta il punto 3 (chi installa può preparare un'icona che lo esegue). Per
chiudere: `Ctrl-C` nella finestra del programma, o chiudi quella finestra.

Su `viper-testnet-7` non serve altro: il programma conosce il nodo pubblico, il distributore di
monete di prova e la pagina di verifica. Su un'altra rete si indicano all'avvio: `pqcd gui
<portafoglio> --node <indirizzo> --faucet <indirizzo> --base-url <indirizzo> --genesis
<genesis.json>`. `pqcd gui --help` elenca tutte le opzioni.

### Il primo sigillo

La prima volta la pagina chiede due cose, una volta sola:

- **monete di prova**: premi «Chiedi monete di prova». Sono gratuite e non hanno valore;
  servono a pagare il costo dei sigilli sulla rete di prova;
- **la seconda firma**: ogni sigillo porta due firme di due famiglie diverse (ML-DSA e
  SLH-DSA), così resta valido anche se un giorno una delle due venisse rotta. La seconda va
  registrata sulla rete: premi «Attiva la seconda firma» e scrivi la frase segreta. Dopo
  qualche blocco è attiva.

Poi: scegli il file, «Calcola il costo», controlla, scrivi la frase segreta, «Sigilla». In
meno di un minuto la pagina mostra il blocco e offre i file da scaricare.

**Conserva il file della prova insieme al documento.** È un file `.evidence.json`: con quello
chiunque verifica il documento senza la rete e senza fidarsi di te. Una copia resta anche nella
cartella `~/.viper/evidence` di questo computer.

Più file scelti insieme fanno **un solo sigillo** (un «gruppo»): un solo costo, e un file della
prova per ciascun documento.

### Che cosa prova un sigillo

- che **questi byte, esattamente questi**, esistevano quando è stato fatto il blocco indicato.
  Basta cambiare una virgola e la verifica dice «non è il file sigillato»;
- che **la chiave di questo portafoglio** ha firmato per loro, con due firme post-quantistiche.

### Che cosa NON prova

- **Chi sei.** Sulla rete c'è un indirizzo, non un nome. Che quell'indirizzo sia del notaio,
  dello studio o dell'ente, lo si stabilisce altrove (per esempio pubblicando l'indirizzo sul
  proprio sito o in un atto).
- **Che il contenuto sia vero**, o che il documento abbia **valore legale**. Un sigillo non è
  una firma elettronica qualificata né una marca temporale qualificata ai sensi di eIDAS, e non
  sostituisce un atto notarile.
- **L'ora esatta.** L'ora del blocco la dichiara chi ha prodotto il blocco. Quando la prova
  contiene ancoraggi esterni (marche temporali RFC 3161, OpenTimestamps) la pagina mostra «
  esisteva di certo prima del…»; il file della prova li contiene se lo scarichi di nuovo
  qualche ora dopo.
- **Nulla su un foglio stampato.** Il QR lega un testo a un originale digitale sigillato: un
  foglio con il QR può essere una fotocopia, e un QR può essere stampato su un altro testo.
  Vedi [print-qr.md](print-qr.md).
- **Il rinnovo non rende valide le firme** che trova nei documenti e non le rende qualificate:
  prova che quei file, con quelle firme dentro, esistevano prima di una certa data. Il giudizio
  sugli elenchi di fiducia UE non è un rapporto di validazione ai sensi di eIDAS. Vedi
  `KNOWN-ISSUES.md` R-22.

E in generale: `viper-testnet-7` è una **rete di prova**, gestita da un solo operatore, che può
fermarsi. Non affidarle l'unica prova di qualcosa che conta.

### Sicurezza, in breve

- La pagina risponde solo sull'indirizzo `127.0.0.1` di questo computer. Un altro computer
  della rete non la raggiunge.
- L'indirizzo che il programma scrive all'avvio contiene una chiave valida solo per quella
  sessione. Senza quella chiave il programma non fa nulla. Non incollare quell'indirizzo in
  una chat mentre il programma è aperto.
- La frase segreta viaggia una volta dal browser al programma, dentro il computer, viene usata
  per firmare e cancellata dalla memoria. Non viene scritta in nessun file né in nessun
  registro. Le chiavi non arrivano mai al browser.
- Un sito aperto in un'altra scheda non può comandare il programma: le richieste che non
  vengono da questa pagina sono rifiutate.
- Il programma si fida del computer su cui gira. Su un computer usato da più persone, o
  infetto, nessuna interfaccia protegge un portafoglio: usa un computer tuo.
- I file che scegli vengono copiati in una cartella temporanea privata e cancellati quando il
  programma si chiude (`Ctrl-C`, o chiudendo la sua finestra).

### Limiti di questa versione

- Si avvia da un terminale (o da un'icona preparata da chi installa): non c'è un programma di
  installazione né un'applicazione per Windows o macOS; i binari pubblicati sono per Linux.
- Il portafoglio si crea e si recupera dal terminale (`pqcd wallet create`,
  `import-mnemonic`), non dalla pagina.
- Un file più grande di 512 MiB va sigillato dal terminale, o alzando il limite con
  `--max-upload-mib`.
- Il rinnovo chiede il percorso della cartella scritto a mano (un browser non può indicare al
  programma una cartella del disco), e rinnova un archivio alla prima generazione; il rinnovo
  di un pacchetto già rinnovato e le esportazioni (`pqcd export`) restano comandi.
- Revocare un sigillo, trasferire monete, gestire le chiavi: restano comandi.
- Provata con richieste automatiche contro una rete locale e contro il binario; l'aspetto
  della pagina è stato controllato in un browser, non da utenti veri.

---

## English

### What it is

`pqcd gui` opens a page in the browser of this computer. From the page you do what so far took
commands:

- **Seal**: choose a PDF (or any file), see what it costs, confirm with the passphrase of the
  wallet. When the network has written the seal into a block you download the *evidence file*,
  the PDF with the QR to print, and the QR as an image.
- **Verify**: choose a file and, if you have it, its evidence file. The page says whether it is
  exactly the file that was sealed, or not.
- **Renew**: you name a folder of signed documents (signed PDFs, `.p7m`, time-stamps). The
  program lists the signatures it finds, says in plain words where they stand, and seals the
  whole folder with one seal.

A status line at the top shows the network, whether the node answers, the address of the
wallet, its balance, and the button that asks for test coins.

The page is not a website. The `pqcd` program serves it on your computer; it answers this
computer only (address `127.0.0.1`) and only while the program is open. It loads nothing from
the Internet. **Your files do not leave the computer**: only their fingerprint goes to the
network, a string of numbers the content cannot be worked out from.

### Starting it

Once, with the help of whoever installs the program:

1. install `pqcd` (see the [README](../README.md));
2. make the wallet: `pqcd wallet create --network viper-testnet-7`. The program asks for a
   passphrase and shows **24 words to write on paper**: they are the only way to recover the
   wallet. This step is done in the terminal and not in the page, on purpose: the words must
   not pass through the browser;
3. start the interface: `pqcd gui`. The browser opens. If it does not, the program prints an
   address starting with `http://127.0.0.1:` to copy into the browser.

From the second day step 3 is enough (the installer can prepare an icon that runs it). To
close: `Ctrl-C` in the window of the program, or close that window.

On `viper-testnet-7` nothing else is needed: the program knows the public node, the faucet of
test coins and the verification page. On another network they are given at start: `pqcd gui
<wallet> --node <address> --faucet <address> --base-url <address> --genesis <genesis.json>`.
`pqcd gui --help` lists every option.

### The first seal

The first time the page asks for two things, once:

- **test coins**: press "Ask for test coins". They are free and have no value; they pay the
  cost of seals on the test network;
- **the second signature**: every seal carries two signatures of two different families
  (ML-DSA and SLH-DSA), so it holds even if one of them were broken one day. The second has to
  be registered on the network: press "Switch on the second signature" and type the
  passphrase. It is active a few blocks later.

Then: choose the file, "Work out the cost", check, type the passphrase, "Seal". In less than a
minute the page shows the block and offers the files to download.

**Keep the evidence file with the document.** It is a `.evidence.json` file: with it anyone
verifies the document without the network and without trusting you. A copy also stays in the
`~/.viper/evidence` folder of this computer.

Several files chosen together make **one seal** (a batch): one cost, and one evidence file for
each document.

### What a seal proves

- that **these bytes, exactly these**, existed when the block shown was made. Change a comma
  and the check says "this is not the sealed file";
- that **the key of this wallet** signed for them, with two post-quantum signatures.

### What it does NOT prove

- **Who you are.** The network holds an address, not a name. That the address belongs to the
  notary, the firm or the office is established elsewhere (for instance by publishing the
  address on one's own site or in a deed).
- **That the content is true**, or that the document has **legal value**. A seal is neither a
  qualified electronic signature nor a qualified time-stamp under eIDAS, and it does not
  replace a notarial deed.
- **The exact time.** The time of a block is stated by whoever made the block. When the
  evidence carries external anchors (RFC 3161 time-stamps, OpenTimestamps) the page shows "it
  certainly existed before…"; the evidence file has them if you download it again some hours
  later.
- **Anything about a printed sheet.** The QR ties a text to a sealed digital original: a sheet
  with the QR may be a photocopy, and a QR can be printed on another text. See
  [print-qr.md](print-qr.md).
- **A renewal does not make the signatures** it finds in the documents valid, or qualified: it
  proves that those files, with those signatures inside, existed before a date. The assessment
  against the EU trusted lists is not a validation report under eIDAS. See `KNOWN-ISSUES.md`
  R-22.

And in general: `viper-testnet-7` is a **test network**, run by one operator, and it can stop.
Do not give it the only proof of something that matters.

### Security, briefly

- The page answers on the `127.0.0.1` address of this computer only. Another computer on the
  network cannot reach it.
- The address the program prints at start carries a key that is valid for that session only.
  Without that key the program does nothing. Do not paste that address into a chat while the
  program is open.
- The passphrase travels once from the browser to the program, inside the computer; it is used
  to sign and wiped from memory. It is written to no file and no log. Keys never reach the
  browser.
- A site open in another tab cannot drive the program: requests that do not come from this
  page are refused.
- The program trusts the computer it runs on. On a computer shared by several people, or an
  infected one, no interface protects a wallet: use a computer of your own.
- The files you choose are copied to a private temporary folder and removed when the program
  is closed (`Ctrl-C`, or closing its window). If the program is killed outright (`kill -9`, the
  power going), the folder stays; the next time `pqcd gui` starts it removes the folders whose
  program is no longer running.
- The page can be used from the keyboard: `Tab` reaches the list of tabs once, the arrow keys,
  `Home` and `End` move between Seal, Verify and Renew. It is checked with axe-core in a headless
  browser (`scripts/gui-a11y.js`: no violation of WCAG 2.2 A and AA that a program can find). It
  has not been tried by a person who uses a screen reader.

### Limits of this version

- It is started from a terminal (or from an icon the installer prepares): there is no
  installer and no application for Windows or macOS; the published binaries are for Linux.
- The wallet is made and recovered from the terminal (`pqcd wallet create`,
  `import-mnemonic`), not from the page.
- A file larger than 512 MiB is sealed from the terminal, or by raising the limit with
  `--max-upload-mib`.
- Renewal asks for the path of the folder typed by hand (a browser cannot point the program at
  a folder of the disk), and renews an archive at its first generation; renewing a package
  that was already renewed, and the exports (`pqcd export`), stay commands.
- Revoking a seal, transferring coins, managing keys: these stay commands.
- Tested with scripted requests against a local network and against the binary; the look of
  the page was checked in a browser, not by real users.

---

## For the technician

| | |
|---|---|
| Command | `pqcd gui [<keystore>] [--node <url>] [--faucet <url>] [--port <n>] [--no-open] [--max-upload-mib <n>] [--wait-secs <n>] [--base-url <url>] [--genesis <genesis.json>] [--evidence-dir <dir>]` |
| Keystore | the one named; else the only `*.json` under `~/.viper/keystore/` (several: an error that asks which); none: the page verifies and does not seal |
| Listens on | `127.0.0.1:<port>`, a free port unless `--port`; never another address |
| Who may ask | `Host` must be `127.0.0.1:<port>` or `localhost:<port>`; `Origin`, when sent, must be that origin; `Sec-Fetch-Site`, when sent, must be `same-origin` or `none`. Every route under `/api/` needs `Authorization: Bearer <token>`: the token is random per run (256 bits), printed once in the fragment of the address (`/#t=<token>`), kept by the page in `sessionStorage` (scoped to this origin, port included) and compared in constant time. No cookie is set |
| Page | one HTML document; style and script inline, named by SHA-256 in `Content-Security-Policy: default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…'; connect-src 'self'; …`; `Cache-Control: no-store`; no external resource; Italian and English, the first from `Accept-Language` |
| Uploads | `POST /api/upload?name=…`, the body is the file; written to a private directory (mode 0700) under the system temporary directory as it arrives, never held whole in memory; stopped at `--max-upload-mib` (default 512) with HTTP 413; removed when the program stops (Ctrl-C, hang-up, termination) |
| Same code as the commands | seal: `pqcd wallet attest` (long-lived profile: SHA3-384, ML-DSA + SLH-DSA), `pqcd batch build`/`stamp` for several files, `pqcd evidence fetch`, `pqcd print stamp`/`qr`; verify: `pqcd evidence verify`, `pqcd print check`; renew: `pqcd renew scan [--eu-trust]`, `renew anchor`; wallet: `pqcd wallet faucet`, `wallet lt-key-add` |
| Scripts | the same routes answer a script that sends the token as a bearer: see `crates/pqcd/tests/gui_e2e.rs` |
| Evidence kept | `--evidence-dir` (default `~/.viper/evidence`): one `<attestation id, 16 characters>-<n>-<name>.evidence.json` per document; "verify" with the file alone looks there |

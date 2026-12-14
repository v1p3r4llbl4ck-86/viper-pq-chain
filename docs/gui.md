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

Su un computer Linux con ambiente grafico, o su un Mac con processore Apple (dalla 0.21.0), basta
un comando, una volta, da chi installa:

```bash
curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/install-desktop.sh | bash
```

Su Windows a 64 bit (dalla 0.21.0) lo stesso lavoro lo fa `scripts/install-desktop.ps1`: si salva
il file e, da PowerShell, `powershell -ExecutionPolicy Bypass -File install-desktop.ps1`. Mette il
programma in `%LOCALAPPDATA%\Viper` e l'icona «Viper - Sigilla e verifica» nel menu Start e sul
desktop, senza diritti di amministratore. Sul Mac l'icona è un file sul desktop con lo stesso nome.

Lo script scarica la release firmata, ne verifica la firma, e mette nel menu delle applicazioni
(e sulla scrivania, se c'è) l'icona **«Viper — Sigilla e verifica»**. Non serve essere
amministratori; `--uninstall` toglie tutto tranne portafogli e prove.

Da lì in poi non si scrive più nessun comando:

1. si apre l'icona: compare la finestra del programma;
2. **la prima volta** quella finestra crea il portafoglio insieme a te: chiede una frase
   segreta (almeno 8 caratteri), mostra **24 parole da scrivere su carta** (sono l'unico modo
   di recuperare il portafoglio), ne richiede una per controllo e poi le cancella dallo
   schermo. Se non le scrivi, o rinunci, non viene creato nulla. Le parole compaiono solo in
   quella finestra e non nella pagina, di proposito: non devono passare dal browser;
3. si apre il browser sulla pagina. Se non si apre, il programma scrive un indirizzo che
   comincia con `http://127.0.0.1:` da copiare nel browser.

Chi preferisce i comandi fa come prima: `pqcd wallet create --network viper-testnet-7`, poi
`pqcd gui` (`--no-setup` se non vuole la proposta di creare il portafoglio).

Per chiudere: chiudi la finestra del programma, o `Ctrl-C` al suo interno.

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

- I binari pubblicati sono per Linux (x86_64, glibc 2.35 o successiva) e, dalla 0.21.0, per
  Windows (x86_64) e macOS (arm64, dalla versione 12). Su Windows e macOS il programma non è
  firmato con un certificato del produttore del sistema: la sua autenticità è la firma Sigstore
  della release, che l'installazione verifica; aperto a mano, il sistema può chiedere conferma.
  Su Windows i file delle chiavi non hanno un permesso loro: li protegge la cartella del profilo
  utente in cui stanno (e la passphrase che li cifra). Su questi due sistemi è provato a ogni
  release che il programma si compila, si installa e risponde; la creazione del portafoglio e il
  sigillo dalla finestra sono provati a mano solo su Linux. Chi **riceve** un documento sigillato non ha bisogno di niente di tutto
  questo: lo verifica da qualsiasi sistema nella
  [pagina di verifica nel browser](browser-verifier.md).
- Il portafoglio si crea nella finestra del programma al primo avvio, non nella pagina; si
  recupera dalle 24 parole solo dal terminale (`pqcd wallet import-mnemonic`).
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

On a Linux computer with a desktop, or on a Mac with an Apple processor (from 0.21.0), one command
is enough, once, by whoever installs:

```bash
curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/install-desktop.sh | bash
```

On 64-bit Windows (from 0.21.0) the same job is done by `scripts/install-desktop.ps1`: save the
file and, in PowerShell, `powershell -ExecutionPolicy Bypass -File install-desktop.ps1`. It puts
the program in `%LOCALAPPDATA%\Viper` and the icon "Viper - Sigilla e verifica" in the Start menu
and on the desktop, with no administrator rights. On the Mac the icon is a file on the desktop
with the same name.

The script downloads the signed release, verifies its signature, and puts the icon
**"Viper — Seal and verify"** in the applications menu (and on the desktop, when there is
one). No administrator rights; `--uninstall` removes everything but wallets and evidence.

From there on no command is typed:

1. open the icon: the window of the program appears;
2. **the first time** that window makes the wallet with you: it asks for a passphrase (at
   least 8 characters), shows **24 words to write on paper** (the only way to recover the
   wallet), asks one of them back as a check and then wipes them from the screen. If you do
   not write them, or give up, nothing is made. The words appear in that window only and not
   in the page, on purpose: they must not pass through the browser;
3. the browser opens on the page. If it does not, the program prints an address starting with
   `http://127.0.0.1:` to copy into the browser.

Whoever prefers commands does as before: `pqcd wallet create --network viper-testnet-7`, then
`pqcd gui` (`--no-setup` to not be offered a wallet).

To close: close the window of the program, or `Ctrl-C` inside it.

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

- The published binaries are for Linux (x86_64, glibc 2.35 or later) and, from 0.21.0, for
  Windows (x86_64) and macOS (arm64, version 12 or later). On Windows and macOS the program is
  not signed with a certificate of the maker of the system: its authenticity is the Sigstore
  signature of the release, which the installation verifies; opened by hand, the system may ask
  for confirmation. On Windows the key files have no permission of their own: the folder of the
  user profile they are in protects them (and the passphrase that encrypts them). On these two
  systems every release proves that the program builds, installs and answers; making the wallet
  and sealing from the window are tried by hand on Linux only. Whoever **receives** a sealed document needs none of this: they verify it
  from any system on the [verification page in the browser](browser-verifier.md).
- The wallet is made in the window of the program at the first start, not in the page; it is
  recovered from the 24 words from the terminal only (`pqcd wallet import-mnemonic`).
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

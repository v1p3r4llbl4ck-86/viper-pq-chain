# Running a validator as a guest

For an organisation that has been invited to run a validator of `viper-testnet-7` and does not
work with blockchains. What it takes, what it costs, what happens when the machine is off, how
to leave. Italian first, [English below](#english). The technical guide is
[validator-onboarding.md](validator-onboarding.md).

Admission is **open, by invitation**: you ask with the *Validator request* issue form of the
repository ([open it](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/issues/new?template=validator-request.yml)), and the network's operator decides case by case.
L'ammissione è **aperta su invito**: si chiede con il modulo di issue *Validator request* del
repository ([aprilo](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/issues/new?template=validator-request.yml)) e l'operatore della rete decide caso per caso.

---

## Italiano

### Che cosa vi si chiede

Di tenere acceso un programma, `pqcd`, su un server vostro. Il programma riceve i blocchi della
rete, li controlla uno per uno e, se sono corretti, li firma con una chiave che resta sul vostro
server. Un blocco vale quando lo ha firmato un numero sufficiente di validatori. Oggi i
validatori sono quattro e sono tutti dell'autore: è il limite che questo invito serve a
togliere.

Sulla rete non passano documenti. Passano impronte (hash) e firme: chi usa la rete per dare una
data certa a un file registra l'impronta, il file resta dove sta. Tutto quello che il vostro
nodo vede è pubblico.

`viper-testnet-7` è una **rete di prova**. Le sue monete sono monete di prova: non hanno valore,
non si comprano e non si vendono. Non vi si chiede denaro e non ne ricevete.

### Che cosa serve

| | |
|---|---|
| Macchina | Un server Linux x86_64 (Ubuntu 22.04 o successivo, Debian 12 o successivo), anche virtuale. La guida tecnica chiede 4 vCPU, 8 GB di memoria e 100 GB di disco per stare larghi negli anni. I nostri validatori oggi usano molto meno: uno gira con il tetto di 1 CPU e 1 GB, occupa circa 50 MB di memoria e, al blocco 19 142, 211 MB di disco. |
| Rete | Solo connessioni in uscita. Nessuna porta da aprire verso internet. |
| Orologio | Sincronizzato (`chrony` o `systemd-timesyncd`). |
| Persona | Chi sa collegarsi al server e lanciare un comando. Non serve conoscere la blockchain. |
| Tempo | Un pomeriggio per l'avvio. Poi un aggiornamento quando esce una versione che cambia le regole: lo annunciamo con l'altezza di blocco a cui scatta. |

### I passi

1. **Il nodo.** Un comando scarica il programma, ne verifica la firma e avvia il nodo come
   servizio. Il nodo scarica la catena e la ricontrolla dall'inizio.

   ```bash
   curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-testnet.sh | sudo bash -s -- --systemd
   ```

2. **La richiesta.** Un secondo comando crea il vostro portafoglio (una passphrase e 24 parole
   da scrivere su carta), prepara la chiave con cui il nodo firma e scrive il file
   `validator-request.txt` nella cartella del nodo: cinque campi (rete, nome, indirizzo, chiave
   pubblica, identificativo di rete), circa 4 KB perché la chiave pubblica ML-DSA-65 è lunga.
   Ce lo mandate aprendo una issue con il modulo
   [*Validator request*](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/issues/new?template=validator-request.yml) e incollando il file com'è,
   come testo, nel campo apposito: non ricopiatelo a mano. Non contiene segreti. Prima di
   toccare qualcosa potete vedere che cosa farà con `request --dry-run`. Se il faucet rifiuta
   (una richiesta per indirizzo e per IP ogni 24 ore) lo script mostra la sua risposta e va
   avanti: il conto lo apriamo noi con il deposito.

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-validator.sh
   sudo bash join-validator.sh request --name "nome-della-vostra-organizzazione" --dry-run   # facoltativo: solo mostra
   sudo bash join-validator.sh request --name "nome-della-vostra-organizzazione"
   sudo systemctl restart viper-testnet
   ```

3. **Il deposito.** Per entrare un validatore blocca un deposito di 1 000 000 000 000 unità di
   moneta di prova. Ve lo mandiamo noi sull'indirizzo che ci avete dato.

4. **La registrazione.** Quando il deposito è arrivato:

   ```bash
   sudo bash join-validator.sh register
   ```

   Il validatore resta candidato fino alla prossima altezza di attivazione (ogni 60 blocchi;
   a rete ferma un blocco al minuto, quindi fino a un'ora) e da lì firma.

5. **Il controllo.** `sudo bash join-validator.sh status` dice in che stato siete e se gli
   ultimi blocchi portano la vostra firma.

### Se la macchina è spenta

Non vi succede niente: l'assenza non è punita e il deposito non viene toccato. Alla riaccensione
il nodo recupera i blocchi persi e riprende a firmare.

Per la rete cambia il margine. Con cinque validatori un blocco ne richiede quattro: la rete
continua se ne manca uno, si ferma se ne mancano due, e riparte quando torna il quarto. Vi
chiediamo quindi un preavviso per i fermi programmati, non una reperibilità.

### L'unica cosa da non fare

Far girare **due** nodi con la stessa chiave (`validator-keystore.json`). Due nodi con la stessa
chiave possono firmare due blocchi diversi alla stessa altezza: è l'unico comportamento punito.
Chiunque può portarne la prova sulla rete; il deposito viene tagliato e quella chiave non può
più fare il validatore. Per spostare il validatore su un'altra macchina: si spegne la prima, poi
si accende la seconda. Mai una copia «di riserva» accesa.

### Come si esce

```bash
sudo bash join-validator.sh leave
```

Il validatore esce dall'insieme subito e il server si può spegnere. Il deposito resta bloccato
per il periodo di svincolo (201 600 blocchi con le regole in vigore) e poi torna sul vostro
indirizzo. Sono monete di prova: non c'è niente da recuperare. Avvisateci prima, perché finché
non entra un altro validatore la rete ha un margine in meno.

### Che cosa significa, e che cosa no

- Con **un** validatore esterno ogni blocco è visto, ricontrollato e di norma firmato anche da
  qualcuno che non è l'autore. I quattro dell'autore però bastano ancora da soli a fare un
  blocco (ne servono quattro su cinque). Un validatore esterno non può quindi impedire niente.
- Con **due** validatori esterni ne servono cinque su sei: nessun blocco esiste senza la firma
  di almeno uno dei due. È il punto in cui la rete smette di dipendere da una sola parte.
- Il vostro nodo conserva una copia completa della catena e la verifica per conto suo: se un
  giorno l'autore sparisse, quella copia resta leggibile e verificabile.
- Non è un servizio con livelli garantiti, né da parte vostra né nostra. Chi entra lo decide il
  gestore della rete, uno alla volta.
- Le regole cambiano a un'altezza di blocco annunciata. Un nodo rimasto alla versione vecchia si
  ferma a quell'altezza e lo dice; non firma blocchi che non capisce.

### Limiti di questa pagina

- Il percorso con `join-validator.sh` è provato su una rete locale di prova
  (`scripts/validators-join-rehearsal.py`: richiesta, deposito, registrazione, attivazione,
  uscita, deposito restituito). Sulla rete pubblica non è ancora entrato nessun validatore
  esterno.
- I numeri su memoria e disco sono quelli dei nostri validatori oggi, con poco traffico.
  Cresceranno con l'uso.
- Il programma per Linux richiede glibc 2.31 o successiva (Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9). Su sistemi più vecchi si usa
  l'immagine del contenitore (vedi la guida tecnica).

---

## English

### What you are asked to do

To keep one program, `pqcd`, running on a server of yours. It receives the network's blocks,
checks each one and, when it is correct, signs it with a key that stays on your server. A block
stands when enough validators have signed it. Today there are four validators and all four
belong to the author: that is the limit this invitation is meant to remove.

No documents travel on the network. Digests and signatures do: someone who uses the network to
give a file a date registers its digest, and the file stays where it is. Everything your node
sees is public.

`viper-testnet-7` is a **test network**. Its coins are test coins: no value, not bought, not
sold. You are not asked for money and you receive none.

### What it takes

| | |
|---|---|
| Machine | A Linux x86_64 server (Ubuntu 22.04 or later, Debian 12 or later), virtual is fine. The technical guide asks for 4 vCPU, 8 GB of memory and 100 GB of disk, to be comfortable for years. Our validators use far less today: one runs capped at 1 CPU and 1 GB, takes about 50 MB of memory and, at block 19 142, 211 MB of disk. |
| Network | Outgoing connections only. No port to open to the internet. |
| Clock | Synchronised (`chrony` or `systemd-timesyncd`). |
| Person | Someone who can log in to the server and run a command. No blockchain knowledge. |
| Time | One afternoon to start. Then an update when a release changes the rules: we announce it with the block height it takes effect at. |

### The steps

1. **The node.** One command downloads the program, verifies its signature and starts the node
   as a service. The node downloads the chain and checks it from the beginning.

   ```bash
   curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-testnet.sh | sudo bash -s -- --systemd
   ```

2. **The request.** A second command makes your wallet (a passphrase and 24 words to write on
   paper), prepares the key the node signs with and writes the file `validator-request.txt`
   in the node's directory: five fields (network, name, address, public key, network
   identifier), about 4 KB because the ML-DSA-65 public key is long. You send it to us by
   opening an issue with the [*Validator request*](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/issues/new?template=validator-request.yml) form
   and pasting the file as it is, as text, in its field: do not retype it. Nothing in it is
   secret. To see what the command will do before it touches anything, run `request
   --dry-run`. If the faucet refuses (one request per address and per IP every 24 hours) the
   script shows its answer and goes on: we open the account with the bond.

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-validator.sh
   sudo bash join-validator.sh request --name "your-organisation" --dry-run   # optional: only shows
   sudo bash join-validator.sh request --name "your-organisation"
   sudo systemctl restart viper-testnet
   ```

3. **The bond.** To enter, a validator locks a bond of 1 000 000 000 000 units of test coin. We
   send it to the address you gave us.

4. **The registration.** Once the bond has arrived:

   ```bash
   sudo bash join-validator.sh register
   ```

   The validator is a candidate until the next activation height (every 60 blocks; an idle
   network makes one block a minute, so up to an hour) and signs from there.

5. **The check.** `sudo bash join-validator.sh status` says where you stand and whether the
   last blocks carry your signature.

### When the machine is off

Nothing happens to you: absence is not punished and the bond is not touched. When the node
comes back it fetches the blocks it missed and signs again.

For the network the margin changes. With five validators a block needs four: the network goes
on with one missing, stops with two missing, and starts again when the fourth is back. So we
ask for notice of planned downtime, not for someone on call.

### The one thing not to do

Running **two** nodes with the same key (`validator-keystore.json`). Two nodes with one key can
sign two different blocks at the same height: it is the only behaviour that is punished. Anyone
can bring the proof to the network; the bond is cut and that key can never validate again. To
move the validator to another machine: switch the first off, then switch the second on. Never a
"spare" copy left running.

### Leaving

```bash
sudo bash join-validator.sh leave
```

The validator is out of the set at once and the server can be switched off. The bond stays
locked for the unbonding period (201 600 blocks under the rules in force) and then returns to
your address. These are test coins: there is nothing to recover. Tell us first, because until
another validator joins the network has one less to spare.

### What it means, and what it does not

- With **one** outside validator every block is seen, checked again and normally signed by
  someone who is not the author. The author's four are still enough to make a block on their
  own (four of five are needed). One outside validator can therefore prevent nothing.
- With **two** outside validators five of six are needed: no block exists without the signature
  of at least one of the two. That is where the network stops depending on one party.
- Your node keeps a full copy of the chain and verifies it by itself: if the author vanished one
  day, that copy stays readable and verifiable.
- It is not a service with guaranteed levels, from you or from us. Who joins is decided by the
  network's operator, one at a time.
- Rules change at an announced block height. A node left on the old release stops at that
  height and says so; it does not sign blocks it does not understand.

### Limits of this page

- The path through `join-validator.sh` is rehearsed on a local test network
  (`scripts/validators-join-rehearsal.py`: request, bond, registration, activation, exit, bond
  returned). No outside validator has joined the public network yet.
- The memory and disk figures are those of our validators today, with little traffic. They
  will grow with use.
- The Linux program needs glibc 2.31 or later (Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9). On older systems use the container image (see
  the technical guide).

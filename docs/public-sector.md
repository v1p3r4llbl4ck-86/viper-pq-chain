# Viper PQ Chain per la pubblica amministrazione e la conservazione

*Scheda per enti pubblici, conservatori, archivi e autorità che si occupano di sicurezza
informatica. Stato al 13 dicembre 2026, release v0.20.0, rete di prova `viper-testnet-7`.
English version below.*

## Il problema

I documenti firmati e conservati oggi si reggono su firme e marche temporali classiche
(RSA, ECDSA). Un calcolatore quantistico sufficientemente grande le renderà falsificabili.
Un documento firmato oggi e conservato per vent'anni deve quindi poter dimostrare,
dopo quella data, che la sua firma esisteva ed era integra **prima** che diventasse
attaccabile. La prova va costruita adesso: una prova scritta solo con algoritmi classici
non si recupera dopo la loro rottura.

## Che cosa fa oggi

Ogni punto è provato sulla rete di prova pubblica ed è descritto nel documento indicato.

| Funzione | Che cosa ottiene chi la usa | Dove è descritta |
|---|---|---|
| **Attestazione a lunga durata** | L'impronta di un file (SHA3-384 o superiore) registrata in un blocco con due firme post-quantum di famiglie diverse, ML-DSA (FIPS 204) e SLH-DSA (FIPS 205): è valida solo se lo sono entrambe. È la scelta predefinita dalla v0.16.0. | [`../specs/evidence.md`](../specs/evidence.md), ADR-074 |
| **Rinnovo di pacchetti già firmati** | `pqcd renew` prende un pacchetto di documenti firmati (PDF firmati, `.p7m`, marche `.tsr`, prove `.ots`), registra per ogni firma che cosa risulta oggi e ancora il tutto con firme post-quantum. Con `--eu-trust` il certificato del firmatario viene cercato negli elenchi dei certificatori fidati dell'Unione europea (EU Trusted Lists), e gli elenchi usati restano dentro il pacchetto. Con `--dss <indirizzo>` i file firmati vengono inviati a un'istanza DSS (Digital Signature Service della Commissione europea) scelta dall'ente, e il rapporto di validazione che restituisce viene conservato e ancorato nel pacchetto: è la validazione di quell'istanza in quel giorno, non del programma, e ha valore di validazione qualificata solo se l'istanza è di un prestatore qualificato. | [`../specs/renewal.md`](../specs/renewal.md), ADR-082, ADR-086, ADR-091 |
| **Prova autosufficiente** | Un file di prova che si verifica offline, senza la rete, senza un nodo e senza il progetto: chi la riceve non dipende dalla sopravvivenza di Viper. | [`../specs/evidence.md`](../specs/evidence.md), ADR-080 |
| **Ancoraggi esterni** | Le finestre di blocchi sono ancorate a OpenTimestamps (Bitcoin) e a una marca temporale RFC 3161: una conferma indipendente dalla catena. | ADR-081 |
| **Formati standard** | Export in Evidence Record Syntax (RFC 4998), W3C Verifiable Credential e SCITT signed statement, leggibili da strumenti che non conoscono Viper. | [`../specs/exports.md`](../specs/exports.md), ADR-083 |
| **Firme ibride** | Dalle regole versione 6 (blocco 15 100 di `viper-testnet-7`) blocchi e voti portano una firma composta ML-DSA-65 + ECDSA P-384, valida solo se lo sono entrambe, come raccomandano le agenzie di sicurezza tedesca e francese (BSI, ANSSI). Gli account possono usare la stessa firma composta. | ADR-088, [`../UPGRADES.md`](../UPGRADES.md) |
| **Cambio di algoritmo pianificato** | Ogni algoritmo ha un ciclo di vita deciso sulla catena (attivo, sconsigliato, deprecato, vietato): il passaggio all'algoritmo successivo è una procedura, non un'emergenza. Su `viper-testnet-7` le regole sono già cambiate sei volte, ai blocchi 2 400, 2 500, 4 000, 13 600, 15 100 e 16 600, con i nodi aggiornati uno alla volta. | [`../specs/account-keyset-registry.md`](../specs/account-keyset-registry.md), [`../UPGRADES.md`](../UPGRADES.md) |
| **Uso senza terminale** | `pqcd gui`: un'interfaccia grafica sul proprio computer per sigillare, verificare e rinnovare; le chiavi non escono dal programma. Sul documento stampato si può applicare un QR che apre la verifica dell'originale digitale. | [`gui.md`](gui.md), [`print-qr.md`](print-qr.md) |

## A chi serve e come

- **Conservatori e archivi**: rinnovo post-quantum dei pacchetti di archiviazione esistenti,
  affiancato al processo di conservazione già in uso; la prova esce in Evidence Record
  (RFC 4998), un formato che il settore conosce.
- **Enti che emettono atti e certificati**: attestazione dell'atto digitale e QR sulla copia
  stampata; chiunque verifica l'integrità dal proprio browser, senza caricare il file.
- **Autorità per la sicurezza informatica**: un banco di prova pubblico e con codice
  sorgente consultabile per la migrazione alla crittografia post-quantum: firme ibride,
  impronte da 384 bit, cambio di algoritmo governato, limiti noti dichiarati.

## Che cosa non è (da sapere prima)

- **Non ha valore legale.** Da sola non è un servizio fiduciario qualificato e non
  sostituisce la conservazione a norma. Il valore legale può arrivare solo attraverso un
  prestatore di servizi fiduciari qualificato (QTSP), per esempio nel quadro dei registri
  elettronici qualificati previsti da eIDAS 2.0.
- **È una rete di prova**, con monete senza valore. I quattro validatori sono oggi gestiti
  dallo stesso operatore: la rete non è ancora decentralizzata.
- **Nessun audit indipendente** del codice, finora.
- **Il controllo delle firme classiche nel rinnovo è una ricerca, non una validazione**
  secondo eIDAS o ETSI EN 319 102-1: i limiti precisi sono in
  [`../KNOWN-ISSUES.md`](../KNOWN-ISSUES.md), R-22.
- Tutti i limiti noti, con il loro stato, sono in [`../KNOWN-ISSUES.md`](../KNOWN-ISSUES.md).

## Una prova pilota possibile

Piccola, senza dati personali e senza impegni:

1. un pacchetto di documenti già firmati e conservati, scelto dall'ente (anche fittizio);
2. rinnovo con `pqcd renew scan --eu-trust` e ancoraggio sulla rete di prova;
3. verifica offline della prova e export in Evidence Record (RFC 4998);
4. una pagina di esito: che cosa si dimostra, che cosa no, che cosa servirebbe per
   portarlo nel perimetro legale.

## Licenze

Il percorso di verifica (tutto ciò che serve a un terzo per verificare senza un nodo) è
Apache-2.0; il nodo è BUSL-1.1 e diventa Apache-2.0 alla Change Date; specifiche e
documenti sono CC BY 4.0. Dettagli in [`../LICENSE.md`](../LICENSE.md).

---

# Viper PQ Chain for public administration and long-term archiving

*For public bodies, archives, long-term preservation services and cybersecurity
authorities. As of 13 December 2026, release v0.20.0, test network `viper-testnet-7`.*

## The problem

Documents signed and preserved today rely on classical signatures and time-stamps (RSA,
ECDSA). A large enough quantum computer will make them forgeable. A document kept for
twenty years must be able to show, after that day, that its signature existed and was
intact **before** it became attackable. The proof has to be built now: a record written
with classical algorithms only cannot be rescued after they break.

## What it does today

Each item runs on the public test network and is described in the document named.

| Function | What the user gets | Where |
|---|---|---|
| **Long-lived attestation** | The fingerprint of a file (SHA3-384 or more) recorded in a block with two post-quantum signatures of different families, ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), valid only if both are. The default from v0.16.0. | [`../specs/evidence.md`](../specs/evidence.md), ADR-074 |
| **Renewal of signed packages** | `pqcd renew` takes a package of signed documents (signed PDFs, `.p7m`, `.tsr` time-stamps, `.ots` proofs), records for each signature what can be established today and anchors the whole with post-quantum signatures. With `--eu-trust` the signer certificate is looked up in the EU Trusted Lists, and the lists used are kept in the package. With `--dss <address>` the signed files are sent to a DSS instance (the European Commission's Digital Signature Service) chosen by the organisation, and the validation report it returns is kept and anchored in the package: it is that instance's validation on that day, not the program's, and a qualified validation only if the instance is a qualified provider's. | [`../specs/renewal.md`](../specs/renewal.md), ADR-082, ADR-086, ADR-091 |
| **Self-contained proof** | An evidence file that verifies offline, without the network, a node or the project. | [`../specs/evidence.md`](../specs/evidence.md), ADR-080 |
| **External anchors** | Windows of blocks anchored to OpenTimestamps (Bitcoin) and to an RFC 3161 time-stamp. | ADR-081 |
| **Standard formats** | Exports to Evidence Record Syntax (RFC 4998), W3C Verifiable Credentials and SCITT signed statements. | [`../specs/exports.md`](../specs/exports.md), ADR-083 |
| **Hybrid signatures** | From rules version 6 (block 15 100 of `viper-testnet-7`) blocks and votes carry a composite ML-DSA-65 + ECDSA P-384 signature, valid only if both are, as the German and French agencies (BSI, ANSSI) recommend. Accounts may use the same composite. | ADR-088, [`../UPGRADES.md`](../UPGRADES.md) |
| **Planned algorithm change** | Every algorithm has a lifecycle decided on the chain (active, discouraged, deprecated, banned). The rules of `viper-testnet-7` have already changed six times, at blocks 2 400, 2 500, 4 000, 13 600, 15 100 and 16 600, with nodes upgraded one at a time. | [`../specs/account-keyset-registry.md`](../specs/account-keyset-registry.md), [`../UPGRADES.md`](../UPGRADES.md) |
| **No terminal needed** | `pqcd gui`, a graphical interface on one's own computer to seal, verify and renew; keys never leave the program. A QR on the printed copy opens the verification of the digital original. | [`gui.md`](gui.md), [`print-qr.md`](print-qr.md) |

## What it is not

- **No legal value.** On its own it is not a qualified trust service and does not replace
  legally compliant preservation. Legal value can only come through a qualified trust
  service provider (QTSP), for instance within the qualified electronic ledgers of eIDAS 2.0.
- **A test network**, with coins of no value. The four validators are run by the same
  operator today: the network is not yet decentralised.
- **No independent audit** of the code so far.
- **Checking classical signatures in a renewal is a lookup, not a validation** under eIDAS
  or ETSI EN 319 102-1: see [`../KNOWN-ISSUES.md`](../KNOWN-ISSUES.md), R-22, and the rest of
  that file for every known limit.

## A possible pilot

Small, with no personal data and no commitment: a package of already signed documents
chosen by the organisation (it may be made up) → `pqcd renew scan --eu-trust` and an anchor on
the test network → offline verification and an RFC 4998 export → a one-page outcome: what
is proven, what is not, what would be needed to bring it inside the legal perimeter.

## Licences

The verification path is Apache-2.0; the node is BUSL-1.1 and becomes Apache-2.0 at its
Change Date; specifications and documents are CC BY 4.0. See [`../LICENSE.md`](../LICENSE.md).

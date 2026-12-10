// SPDX-License-Identifier: BUSL-1.1
//! What went wrong, in words for a person who is not a programmer.
//!
//! The functions the page calls are the ones of the commands, and their
//! errors are written for a terminal ("run `pqcd wallet lt-key-add` first").
//! Here each known one gets a sentence in Italian and in English and a code
//! the page acts on; the original text travels beside it as a detail a
//! technician can read. An error never carries a backtrace, and never the
//! passphrase: no function called here puts it in a message.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};

/// An answer that says no.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApiError {
    pub(crate) status: StatusCode,
    /// What the page acts on (`needs_key`, `wrong_passphrase`, …).
    pub(crate) code: &'static str,
    pub(crate) it: String,
    pub(crate) en: String,
    /// The text of the command, for a technician. English.
    pub(crate) detail: Option<String>,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, code: &'static str, it: &str, en: &str) -> Self {
        Self {
            status,
            code,
            it: it.to_string(),
            en: en.to_string(),
            detail: None,
        }
    }

    pub(crate) fn bad_request(it: &str, en: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", it, en)
    }

    pub(crate) fn not_found(it: &str, en: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", it, en)
    }

    pub(crate) fn no_wallet() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "no_wallet",
            "Questo programma è stato avviato senza un portafoglio: può verificare, non sigillare. \
             Chi lo ha installato può crearne uno con «pqcd wallet create» e riavviare.",
            "This program was started without a wallet: it can verify, not seal. Whoever \
             installed it can make one with \"pqcd wallet create\" and start it again.",
        )
    }

    pub(crate) fn no_node() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "no_node",
            "Questo programma non sa a quale nodo della rete rivolgersi. Va avviato con \
             «--node <indirizzo>».",
            "This program does not know which node of the network to talk to. Start it with \
             \"--node <address>\".",
        )
    }

    pub(crate) fn too_large(limit: u64) -> Self {
        let mib = limit / (1024 * 1024);
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "too_large",
            it: format!(
                "Il file è più grande del limite di {mib} MiB di questo programma. Il limite si \
                 cambia all'avvio con «--max-upload-mib»."
            ),
            en: format!(
                "The file is larger than the {mib} MiB limit of this program. The limit is \
                 changed at start with \"--max-upload-mib\"."
            ),
            detail: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({
                "error": {
                    "code": self.code,
                    "it": self.it,
                    "en": self.en,
                    "detail": self.detail,
                }
            })),
        )
            .into_response()
    }
}

/// One known error: what its text contains, and what to say instead.
struct Known {
    needle: &'static str,
    status: StatusCode,
    code: &'static str,
    it: &'static str,
    en: &'static str,
}

const KNOWN: &[Known] = &[
    Known {
        needle: "invalid passphrase",
        status: StatusCode::UNPROCESSABLE_ENTITY,
        code: "wrong_passphrase",
        it:
            "La frase segreta non è quella di questo portafoglio. Nulla è stato firmato né inviato.",
        en: "The passphrase is not the one of this wallet. Nothing was signed or sent.",
    },
    Known {
        needle: "has no SLH-DSA-SHAKE-192s key",
        status: StatusCode::CONFLICT,
        code: "needs_key",
        it: "Questo portafoglio non è ancora pronto a sigillare: va attivata, una volta sola, la \
             seconda firma.",
        en: "This wallet is not ready to seal yet: its second signature has to be switched on, \
             once.",
    },
    Known {
        needle: "becomes active at height",
        status: StatusCode::CONFLICT,
        code: "key_pending",
        it: "La seconda firma è stata attivata ma la rete non la accetta ancora: serve qualche \
             blocco. Riprova tra poco.",
        en: "The second signature was switched on but the network does not accept it yet: it \
             takes a few blocks. Try again shortly.",
    },
    Known {
        needle: "does not exist on the node yet",
        status: StatusCode::CONFLICT,
        code: "no_account",
        it: "Questo portafoglio non ha ancora un conto sulla rete: servono le monete di prova \
             (gratuite) per aprirlo.",
        en: "This wallet has no account on the network yet: it takes (free) test coins to open \
             one.",
    },
    Known {
        needle: "belongs to chain",
        status: StatusCode::CONFLICT,
        code: "wrong_network",
        it: "Il portafoglio è di una rete e il nodo di un'altra: non possono lavorare insieme.",
        en: "The wallet belongs to one network and the node to another: they cannot work \
             together.",
    },
    Known {
        needle: "failed to reach node",
        status: StatusCode::BAD_GATEWAY,
        code: "node_unreachable",
        it: "Il nodo della rete non risponde. Controlla la connessione e riprova: nulla è andato \
             perso.",
        en: "The node of the network does not answer. Check the connection and try again: \
             nothing was lost.",
    },
    Known {
        needle: "failed to reach the faucet",
        status: StatusCode::BAD_GATEWAY,
        code: "faucet_unreachable",
        it: "Il distributore di monete di prova non risponde. Riprova più tardi.",
        en: "The faucet of test coins does not answer. Try again later.",
    },
    Known {
        needle: "the faucet refused",
        status: StatusCode::CONFLICT,
        code: "faucet_refused",
        it: "Il distributore di monete di prova ha detto di no (di solito: una richiesta al \
             giorno per portafoglio).",
        en: "The faucet of test coins said no (usually: one request a day for each wallet).",
    },
    Known {
        needle: "have the same content",
        status: StatusCode::UNPROCESSABLE_ENTITY,
        code: "duplicate_document",
        it: "Due dei file scelti hanno lo stesso identico contenuto: in un sigillo ogni \
             documento compare una volta. Togline uno.",
        en: "Two of the files chosen have the very same content: a seal lists a document once. \
             Remove one.",
    },
    Known {
        needle: "transaction rejected by node",
        status: StatusCode::CONFLICT,
        code: "rejected",
        it: "La rete ha rifiutato la richiesta (spesso: monete di prova insufficienti, o una \
             richiesta precedente ancora in corso). Nulla è stato sigillato.",
        en: "The network refused the request (often: not enough test coins, or an earlier \
             request still under way). Nothing was sealed.",
    },
    Known {
        needle: "is not the document",
        status: StatusCode::UNPROCESSABLE_ENTITY,
        code: "not_the_document",
        it: "Il file non è quello a cui si riferisce la prova: anche un solo byte diverso conta.",
        en: "The file is not the one the evidence is about: even one different byte counts.",
    },
    Known {
        needle: "knows no verification page",
        status: StatusCode::CONFLICT,
        code: "no_base_url",
        it: "Questa versione non conosce la pagina di verifica di questa rete, quindi non può \
             disegnare il QR. Va avviata con «--base-url <indirizzo>».",
        en: "This version does not know the verification page of this network, so it cannot \
             draw the QR. Start it with \"--base-url <address>\".",
    },
    Known {
        needle: "was not stamped",
        status: StatusCode::UNPROCESSABLE_ENTITY,
        code: "pdf_not_stamped",
        it: "Non è stato possibile mettere il QR su questo PDF (per esempio perché è cifrato o \
             danneggiato). Il QR si può scaricare come immagine.",
        en: "The QR could not be put on this PDF (for example because it is encrypted or \
             damaged). The QR can be downloaded as an image.",
    },
    Known {
        needle: "NOT FOUND: the node has no attestation",
        status: StatusCode::NOT_FOUND,
        code: "attestation_not_found",
        it: "La rete non conosce un sigillo con questo identificativo.",
        en: "The network knows no seal with this identifier.",
    },
    Known {
        needle: "rate limiting",
        status: StatusCode::TOO_MANY_REQUESTS,
        code: "rate_limited",
        it: "Il nodo chiede di rallentare: riprova tra un minuto.",
        en: "The node asks to slow down: try again in a minute.",
    },
    Known {
        needle: "is not empty: choose a new directory",
        status: StatusCode::CONFLICT,
        code: "output_exists",
        it: "La cartella di destinazione esiste già e non è vuota: scegline una nuova.",
        en: "The destination folder already exists and is not empty: choose a new one.",
    },
];

/// The whole chain of an error on one line, as the command would print it.
fn chain_text(error: &anyhow::Error) -> String {
    format!("{error:#}")
}

/// An error of a command, in plain words.
pub(crate) fn explain(error: &anyhow::Error) -> ApiError {
    let detail = chain_text(error);
    for known in KNOWN {
        if detail.contains(known.needle) {
            return ApiError {
                status: known.status,
                code: known.code,
                it: known.it.to_string(),
                en: known.en.to_string(),
                detail: Some(detail),
            };
        }
    }
    ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code: "failed",
        it: "Non è andata a buon fine. Il dettaglio qui sotto dice che cosa si è fermato; nulla \
             è stato cambiato oltre a quanto indicato."
            .to_string(),
        en: "It did not work. The detail below says what stopped; nothing was changed beyond \
             what it states."
            .to_string(),
        detail: Some(detail),
    }
}

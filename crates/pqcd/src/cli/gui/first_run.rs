// SPDX-License-Identifier: BUSL-1.1
//! The first run of `pqcd gui` on a computer without a wallet.
//!
//! The person who opens the interface from an icon has never typed
//! `pqcd wallet create`. This program does it with them, in its own window:
//! a passphrase, the 24 words to write on paper, one of them asked back.
//! The words are never sent to the page (ADR-087): they are written on this
//! terminal, and wiped from it once the person has shown they wrote them.
//! Nothing is saved before that; a person who gives up has no wallet, not
//! a wallet they cannot recover.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use pqcd::wallet::Keystore;

/// Shortest passphrase the first run accepts.
pub(crate) const MIN_PASSPHRASE_CHARS: usize = 8;
/// How many times a passphrase or a word may be typed wrong.
const TRIES: usize = 3;

/// The window the first run talks through. The tests script one.
pub(crate) trait Console {
    fn say(&mut self, line: &str);
    /// A line the person types, shown as they type.
    fn ask(&mut self, prompt: &str) -> Result<String>;
    /// A line the person types, not shown.
    fn ask_secret(&mut self, prompt: &str) -> Result<String>;
    /// Wipe what was written so far, the scroll-back included.
    fn clear(&mut self);
}

/// The terminal `pqcd gui` was started in.
pub(crate) struct Terminal;

impl Console for Terminal {
    fn say(&mut self, line: &str) {
        println!("{line}");
    }

    fn ask(&mut self, prompt: &str) -> Result<String> {
        use std::io::Write;
        print!("{prompt}");
        std::io::stdout()
            .flush()
            .context("failed to write on the terminal")?;
        let mut line = String::new();
        let read = std::io::stdin()
            .read_line(&mut line)
            .context("failed to read from the terminal")?;
        if read == 0 {
            bail!("the terminal was closed");
        }
        Ok(line.trim().to_string())
    }

    fn ask_secret(&mut self, prompt: &str) -> Result<String> {
        crate::cli::wallet::prompt_secret(prompt)
    }

    fn clear(&mut self) {
        use std::io::Write;
        // Erase the scroll-back, then the screen, then go to the top.
        print!("\x1b[3J\x1b[2J\x1b[H");
        let _ = std::io::stdout().flush();
    }
}

/// True when the first run can be offered: somebody is there to answer.
pub(crate) fn somebody_is_there() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Italian when the session says so, English otherwise.
pub(crate) fn italian_session() -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("it"))
}

struct Words {
    intro: &'static [&'static str],
    create: &'static str,
    skipped: &'static str,
    passphrase_intro: &'static [&'static str],
    passphrase: &'static str,
    passphrase_again: &'static str,
    too_short: &'static str,
    no_match: &'static str,
    gave_up: &'static str,
    words_intro: &'static [&'static str],
    written: &'static str,
    word_number: &'static str,
    wrong_word: &'static str,
    done: &'static str,
    address: &'static str,
    saved: &'static str,
    next: &'static str,
}

const IT: Words = Words {
    intro: &[
        "Su questo computer non c'è ancora un portafoglio.",
        "Il portafoglio è la chiave con cui sigilli i documenti. Si crea una volta sola.",
        "Senza portafoglio la pagina verifica i documenti ma non li sigilla.",
    ],
    create: "Creo il portafoglio adesso? [S/n] ",
    skipped: "Va bene: la pagina si apre senza portafoglio. Potrai crearlo al prossimo avvio.",
    passphrase_intro: &[
        "",
        "Scegli una frase segreta: protegge il portafoglio su questo computer e ti verrà",
        "chiesta ogni volta che sigilli. Almeno 8 caratteri. Mentre scrivi non si vede nulla.",
    ],
    passphrase: "Frase segreta: ",
    passphrase_again: "Ripeti la frase segreta: ",
    too_short: "Troppo corta: servono almeno 8 caratteri.",
    no_match: "Le due frasi non sono uguali. Riprova.",
    gave_up: "Non ho creato nessun portafoglio. Riavvia il programma per riprovare.",
    words_intro: &[
        "",
        "Queste sono le 24 parole del tuo portafoglio.",
        "SCRIVILE SU CARTA, in ordine, e tieni il foglio al sicuro.",
        "Sono l'unico modo di recuperare il portafoglio se perdi questo computer o la frase",
        "segreta. Non fotografarle e non salvarle in un file. Non verranno mostrate di nuovo.",
        "",
    ],
    written: "Quando le hai scritte tutte, premi Invio. ",
    word_number: "Per controllo, scrivi la parola numero {n}: ",
    wrong_word: "Non è quella. Guarda il foglio e riprova.",
    done: "Portafoglio creato.",
    address: "Indirizzo: {a}",
    saved: "Salvato in: {p}",
    next: "Adesso si apre la pagina: da lì puoi chiedere le monete di prova e sigillare.",
};

const EN: Words = Words {
    intro: &[
        "There is no wallet on this computer yet.",
        "The wallet is the key you seal documents with. It is made once.",
        "Without a wallet the page verifies documents and does not seal them.",
    ],
    create: "Make the wallet now? [Y/n] ",
    skipped: "Fine: the page opens without a wallet. You can make one at the next start.",
    passphrase_intro: &[
        "",
        "Choose a passphrase: it protects the wallet on this computer and you will be asked",
        "for it every time you seal. At least 8 characters. Nothing shows while you type.",
    ],
    passphrase: "Passphrase: ",
    passphrase_again: "Passphrase again: ",
    too_short: "Too short: at least 8 characters.",
    no_match: "The two passphrases differ. Try again.",
    gave_up: "No wallet was made. Start the program again to retry.",
    words_intro: &[
        "",
        "These are the 24 words of your wallet.",
        "WRITE THEM ON PAPER, in order, and keep the sheet safe.",
        "They are the only way to recover the wallet if you lose this computer or the",
        "passphrase. Do not photograph them or save them in a file. They are not shown again.",
        "",
    ],
    written: "When you have written all of them, press Enter. ",
    word_number: "As a check, type word number {n}: ",
    wrong_word: "That is not it. Look at the sheet and try again.",
    done: "Wallet made.",
    address: "Address: {a}",
    saved: "Saved in: {p}",
    next: "The page opens now: from there you can ask for test coins and seal.",
};

fn say_all(console: &mut dyn Console, lines: &[&str]) {
    for line in lines {
        console.say(line);
    }
}

/// The 24 words in four columns, numbered.
pub(crate) fn word_grid(words: &[&str]) -> Vec<String> {
    let rows = words.len().div_ceil(4);
    (0..rows)
        .map(|row| {
            (0..4)
                .filter_map(|column| {
                    let index = column * rows + row;
                    words
                        .get(index)
                        .map(|word| format!("{:>2}. {:<12}", index + 1, word))
                })
                .collect::<Vec<_>>()
                .join(" ")
                .trim_end()
                .to_string()
        })
        .collect()
}

fn ask_passphrase(console: &mut dyn Console, w: &Words) -> Result<Option<String>> {
    say_all(console, w.passphrase_intro);
    for _ in 0..TRIES {
        let first = console.ask_secret(w.passphrase)?;
        if first.chars().count() < MIN_PASSPHRASE_CHARS {
            console.say(w.too_short);
            continue;
        }
        if console.ask_secret(w.passphrase_again)? == first {
            return Ok(Some(first));
        }
        console.say(w.no_match);
    }
    Ok(None)
}

/// Offer to make a wallet for `chain_id` and, when the person goes through
/// with it, save it with `save` and return where. `None`: the person said
/// no, or gave up; nothing was saved. `pick` chooses which word is asked
/// back (a number below 24).
pub(crate) fn offer_wallet(
    console: &mut dyn Console,
    chain_id: &str,
    italian: bool,
    pick: usize,
    save: impl FnOnce(&Keystore) -> Result<PathBuf>,
) -> Result<Option<PathBuf>> {
    let w = if italian { &IT } else { &EN };
    console.say("");
    say_all(console, w.intro);
    let answer = console.ask(w.create)?.to_lowercase();
    if !(answer.is_empty() || answer.starts_with('s') || answer.starts_with('y')) {
        console.say(w.skipped);
        return Ok(None);
    }
    let Some(passphrase) = ask_passphrase(console, w)? else {
        console.say(w.gave_up);
        return Ok(None);
    };
    let (keystore, mnemonic) =
        Keystore::create(chain_id.as_bytes(), pqc_crypto::AlgId::MlDsa65, &passphrase)?;
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    say_all(console, w.words_intro);
    for line in word_grid(&words) {
        console.say(&format!("   {line}"));
    }
    console.say("");
    console.ask(w.written)?;
    let index = pick % words.len().max(1);
    let expected = words.get(index).copied().unwrap_or_default();
    let prompt = w.word_number.replace("{n}", &(index + 1).to_string());
    let mut confirmed = false;
    for _ in 0..TRIES {
        if console.ask(&prompt)?.to_lowercase() == expected {
            confirmed = true;
            break;
        }
        console.say(w.wrong_word);
    }
    // Whatever happened, the words do not stay on the screen.
    console.clear();
    if !confirmed {
        console.say(w.gave_up);
        return Ok(None);
    }
    let path = save(&keystore)?;
    console.say(w.done);
    console.say(&w.address.replace("{a}", &keystore.address));
    console.say(&w.saved.replace("{p}", &path.display().to_string()));
    console.say(w.next);
    console.say("");
    Ok(Some(path))
}

/// The first run on the real terminal, for the network this build knows.
/// `None` when it does not apply or the person declined.
pub(crate) fn first_run() -> Result<Option<PathBuf>> {
    if !somebody_is_there() {
        return Ok(None);
    }
    let Some((chain_id, _)) = pqcd::print::reference::KNOWN_BASE_URLS.first() else {
        return Ok(None);
    };
    let mut pick = [0u8; 1];
    getrandom::fill(&mut pick).map_err(|e| anyhow::anyhow!("no random source: {e}"))?;
    offer_wallet(
        &mut Terminal,
        chain_id,
        italian_session(),
        usize::from(pick[0]),
        |keystore| {
            let path = pqcd::wallet::default_keystore_path(&keystore.address)?;
            keystore.save(&path)?;
            Ok(path)
        },
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A console that answers from a script. An answer of `WORD` is replaced
    /// by the word the last prompt asked for, read from what was shown.
    struct Script {
        answers: VecDeque<&'static str>,
        shown: Vec<String>,
        cleared: bool,
    }

    const WORD: &str = "<the word asked for>";

    impl Script {
        fn new(answers: &[&'static str]) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                shown: Vec::new(),
                cleared: false,
            }
        }

        fn word(&self, number: usize) -> String {
            let tag = format!("{number:>2}. ");
            self.shown
                .iter()
                .find_map(|line| {
                    line.match_indices(&tag).find_map(|(at, _)| {
                        let boundary = at == 0 || line.as_bytes()[at - 1] == b' ';
                        boundary.then(|| {
                            line[at + tag.len()..]
                                .split_whitespace()
                                .next()
                                .unwrap()
                                .to_string()
                        })
                    })
                })
                .expect("the word was shown")
        }

        fn next(&mut self, prompt: &str) -> Result<String> {
            let answer = self.answers.pop_front().context("the script ran out")?;
            if answer == WORD {
                let number: usize = prompt
                    .split(|c: char| !c.is_ascii_digit())
                    .find(|part| !part.is_empty())
                    .unwrap()
                    .parse()
                    .unwrap();
                return Ok(self.word(number));
            }
            Ok(answer.to_string())
        }
    }

    impl Console for Script {
        fn say(&mut self, line: &str) {
            self.shown.push(line.to_string());
        }
        fn ask(&mut self, prompt: &str) -> Result<String> {
            self.next(prompt)
        }
        fn ask_secret(&mut self, prompt: &str) -> Result<String> {
            self.next(prompt)
        }
        fn clear(&mut self) {
            self.cleared = true;
            self.shown.clear();
        }
    }

    fn run(script: &mut Script, pick: usize) -> (Option<PathBuf>, Option<Keystore>) {
        let mut saved = None;
        let path = offer_wallet(script, "viper-testnet-7", true, pick, |keystore| {
            saved = Some(keystore.clone());
            Ok(PathBuf::from("/somewhere/wallet.json"))
        })
        .unwrap();
        (path, saved)
    }

    #[test]
    fn a_person_who_writes_the_words_gets_a_wallet_and_the_words_are_wiped() {
        let mut script = Script::new(&["", "una frase lunga", "una frase lunga", "", WORD]);
        let (path, saved) = run(&mut script, 16);
        assert_eq!(path, Some(PathBuf::from("/somewhere/wallet.json")));
        let keystore = saved.expect("saved");
        assert_eq!(keystore.chain_id_bytes().unwrap(), b"viper-testnet-7");
        assert!(script.cleared, "the words must not stay on the screen");
        assert!(script
            .shown
            .iter()
            .any(|line| line.contains(&keystore.address)));
        // What is on the screen after the wipe names no numbered word.
        assert!(!script.shown.iter().any(|line| line.contains(" 1. ")));
    }

    #[test]
    fn the_keystore_opens_with_the_passphrase_that_was_typed() {
        let mut script = Script::new(&["s", "una frase lunga", "una frase lunga", "", WORD]);
        let (_, saved) = run(&mut script, 0);
        let keystore = saved.expect("saved");
        assert!(keystore.decrypt_seed("una frase lunga").is_ok());
        assert!(keystore.decrypt_seed("un'altra frase").is_err());
    }

    #[test]
    fn saying_no_makes_nothing() {
        let mut script = Script::new(&["n"]);
        let (path, saved) = run(&mut script, 0);
        assert!(path.is_none() && saved.is_none());
    }

    #[test]
    fn a_short_or_mistyped_passphrase_is_asked_again_and_three_failures_make_nothing() {
        let mut script = Script::new(&[
            "",
            "corta",
            "una frase lunga",
            "un'altra frase",
            "una frase lunga",
            "una frase lunga",
            "",
            WORD,
        ]);
        assert!(run(&mut script, 23).1.is_some());

        let mut script = Script::new(&["", "corta", "corta", "corta"]);
        let (path, saved) = run(&mut script, 0);
        assert!(path.is_none() && saved.is_none());
    }

    #[test]
    fn a_person_who_cannot_give_the_word_back_has_no_wallet_and_a_clean_screen() {
        let mut script = Script::new(&[
            "",
            "una frase lunga",
            "una frase lunga",
            "",
            "sbagliata",
            "sbagliata",
            "sbagliata",
        ]);
        let (path, saved) = run(&mut script, 5);
        assert!(path.is_none() && saved.is_none());
        assert!(script.cleared);
    }

    #[test]
    fn the_grid_numbers_twenty_four_words_down_four_columns() {
        let words: Vec<String> = (1..=24).map(|n| format!("w{n}")).collect();
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        let grid = word_grid(&refs);
        assert_eq!(grid.len(), 6);
        assert!(grid[0].starts_with(" 1. w1"));
        assert!(grid[0].contains(" 7. w7") && grid[0].contains("19. w19"));
        assert!(grid[5].contains("24. w24"));
    }
}

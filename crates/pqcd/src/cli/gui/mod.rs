// SPDX-License-Identifier: BUSL-1.1
//! `pqcd gui` — a graphical interface served by the binary itself, on this
//! computer only (ADR-087, `docs/gui.md`).
//!
//! A person who will never type a command seals a file, verifies a file and
//! prints its QR from a page in the browser. The page talks to this process
//! over the loopback address; this process does what the commands do, with
//! the functions the commands call:
//!
//! | screen | functions |
//! |---|---|
//! | seal | `attest_lt_prepare` / `sign_and_submit` (`pqcd wallet attest`), `build_batch` / `stamp_batch` (`pqcd batch`), `fetch_evidence` / `check_fetched` (`pqcd evidence fetch`), `run_stamp` / `run_qr` (`pqcd print`) |
//! | verify | `run_verify` (`pqcd evidence verify`), `check_reference` (`pqcd print check`) |
//! | renew | `scan_package` / `anchor_package` (`pqcd renew scan`, `renew anchor`) |
//! | wallet | `faucet_request` (`pqcd wallet faucet`), `lt_key_add_submit` (`pqcd wallet lt-key-add`) |
//!
//! Nothing here builds a transaction, checks a proof or draws a QR by itself.
//!
//! Who may talk to it (`guard.rs`): requests whose `Host` is this loopback
//! address and port, whose `Origin` (when there is one) is this origin, and
//! that carry the secret of this run: the token of the address printed at
//! start, sent as a bearer by the page that read it from its own address.
//!
//! Keys: the keystore is read and decrypted in this process. The page sends
//! the passphrase once, over loopback; it is used and wiped. No key and no
//! seed is ever in an answer.

mod api;
mod first_run;
mod guard;
mod page;
mod plain;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::sync::Mutex;

use super::wallet::long_term::{flag_value, Node, PreparedAttestation};

pub const GUI_USAGE: &str = "Usage:
  pqcd gui [<keystore>] [--node <url>] [--faucet <url>] [--port <n>] [--no-open] [--no-setup]
           [--max-upload-mib <n>] [--wait-secs <n>] [--base-url <url>]
           [--genesis <genesis.json>] [--evidence-dir <dir>]

Opens a page in the browser of this computer to seal a file, verify a file,
print its QR and renew a folder of signed documents. The page is served by
this program on 127.0.0.1 only, and only while it runs: Ctrl-C stops it.

  <keystore>        the wallet that seals (made with `pqcd wallet create`).
                    Left out: the only keystore under ~/.viper/keystore/.
                    With none there, and a person at the terminal, the
                    program offers to make one before the page opens.
                    Without a wallet the page verifies and does not seal.
  --node            the node to talk to. Left out: the public node of the
                    network of the wallet, when this build knows it
  --faucet          where test coins are asked for. Left out: the faucet of
                    that network, when this build knows it
  --port            the port to listen on (default: a free one)
  --no-open         do not open the browser; the address is printed
  --no-setup        do not offer to make a wallet when there is none
  --max-upload-mib  the largest file the page may send (default 512)
  --wait-secs       how long to wait for a block (default 120)
  --base-url        where the verification page of the network lives, for the
                    QR, on a network this build does not know
  --genesis         the genesis.json of the network, to check evidence of a
                    network this build does not know
  --evidence-dir    where a copy of every evidence file is kept
                    (default ~/.viper/evidence)

What a seal proves: that these exact bytes existed when the block was made,
and that the key of this wallet signed for them. Not who holds that key, and
no legal value by itself.";

const DEFAULT_MAX_UPLOAD_MIB: u64 = 512;
const DEFAULT_WAIT_SECS: u64 = 120;

/// The command line of `pqcd gui`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuiConfig {
    pub(crate) keystore: Option<PathBuf>,
    pub(crate) node: Option<String>,
    pub(crate) faucet: Option<String>,
    pub(crate) port: u16,
    pub(crate) open: bool,
    /// Offer to make a wallet when there is none.
    pub(crate) setup: bool,
    pub(crate) max_upload: u64,
    pub(crate) wait_secs: u64,
    pub(crate) base_url: Option<String>,
    pub(crate) genesis: Option<PathBuf>,
    pub(crate) evidence_dir: Option<PathBuf>,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            keystore: None,
            node: None,
            faucet: None,
            port: 0,
            open: true,
            setup: true,
            max_upload: DEFAULT_MAX_UPLOAD_MIB * 1024 * 1024,
            wait_secs: DEFAULT_WAIT_SECS,
            base_url: None,
            genesis: None,
            evidence_dir: None,
        }
    }
}

/// Arguments of `pqcd gui` (`args[0..2]` = `pqcd gui`).
pub(crate) fn parse_args(args: &[String]) -> Result<GuiConfig> {
    let mut config = GuiConfig::default();
    let mut i = 2;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--no-open" => {
                config.open = false;
                i += 1;
                continue;
            }
            "--no-setup" => {
                config.setup = false;
                i += 1;
                continue;
            }
            "--help" | "-h" => bail!("{GUI_USAGE}"),
            _ if !arg.starts_with("--") => {
                if config.keystore.replace(PathBuf::from(arg)).is_some() {
                    bail!("one keystore at a time\n{GUI_USAGE}");
                }
                i += 1;
                continue;
            }
            _ => {}
        }
        let value = flag_value(args, i, arg)?;
        match arg {
            "--node" => config.node = Some(value.trim_end_matches('/').to_string()),
            "--faucet" => config.faucet = Some(value.trim_end_matches('/').to_string()),
            "--port" => {
                config.port = value
                    .parse()
                    .context("--port must be a port number (0 for a free one)")?;
            }
            "--max-upload-mib" => {
                let mib: u64 = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=65_536).contains(n))
                    .context("--max-upload-mib must be between 1 and 65536")?;
                config.max_upload = mib * 1024 * 1024;
            }
            "--wait-secs" => {
                config.wait_secs = value
                    .parse()
                    .context("--wait-secs must be a number of seconds")?;
            }
            "--base-url" => config.base_url = Some(value.to_string()),
            "--genesis" => config.genesis = Some(PathBuf::from(value)),
            "--evidence-dir" => config.evidence_dir = Some(PathBuf::from(value)),
            _ => bail!("unknown flag: {arg}\n{GUI_USAGE}"),
        }
        i += 2;
    }
    Ok(config)
}

/// The keystore to use when none is named: the only one under
/// `~/.viper/keystore/`. `None` when there is none; an error when there are
/// several, because guessing which wallet pays is not this program's call.
fn default_keystore() -> Result<Option<PathBuf>> {
    let Ok(dir) = pqcd::wallet::default_wallet_dir() else {
        return Ok(None);
    };
    let dir = dir.join("keystore");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(None);
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "json") && path.is_file())
        .collect();
    found.sort();
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop()),
        n => bail!(
            "{n} keystores under {}: name the one to use, `pqcd gui <keystore>`",
            dir.display()
        ),
    }
}

/// A file the page sent, on disk.
pub(crate) struct Upload {
    pub(crate) path: PathBuf,
    pub(crate) name: String,
}

/// One document of a seal.
pub(crate) struct SealDocument {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    /// SHA3-384 of the file, hex.
    pub(crate) digest: String,
    /// The batch proof of the document, when the seal covers several.
    pub(crate) proof: Option<PathBuf>,
    /// The evidence file, once the seal is in a block and was checked.
    pub(crate) evidence: Option<PathBuf>,
}

/// A seal that was sent to the node.
pub(crate) struct SentSeal {
    pub(crate) node: Node,
    pub(crate) tx_hash: [u8; 32],
    pub(crate) chain_name: String,
}

/// What the page is told once a seal is in a block and its evidence is kept.
#[derive(Clone)]
pub(crate) struct SealOutcome {
    pub(crate) height: u64,
    pub(crate) time_utc: String,
    pub(crate) anchor_unverified: bool,
}

/// A seal, from the files chosen to the evidence kept.
pub(crate) struct SealJob {
    pub(crate) dir: PathBuf,
    pub(crate) documents: Vec<SealDocument>,
    /// Built and priced, waiting for the passphrase.
    pub(crate) prepared: Option<PreparedAttestation>,
    pub(crate) sent: Option<SentSeal>,
    pub(crate) outcome: Option<SealOutcome>,
}

#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) uploads: HashMap<String, Upload>,
    pub(crate) seals: HashMap<String, Arc<Mutex<SealJob>>>,
}

/// Everything a request needs: the settings of this run and what the page
/// has sent so far.
pub(crate) struct Gui {
    pub(crate) port: u16,
    /// The secret of the address printed at start.
    pub(crate) token: String,
    pub(crate) keystore: Option<PathBuf>,
    pub(crate) node: Option<String>,
    pub(crate) faucet: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) genesis: Option<PathBuf>,
    pub(crate) max_upload: u64,
    pub(crate) wait_secs: u64,
    /// Files of this run; removed when the program stops.
    pub(crate) work: PathBuf,
    /// Copies of the evidence files, kept.
    pub(crate) evidence_dir: PathBuf,
    pub(crate) inner: Mutex<Inner>,
}

pub(crate) type SharedGui = Arc<Gui>;

/// 16 random bytes, in hex.
pub(crate) fn random_hex() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no random source: {e}"))?;
    Ok(hex::encode(bytes))
}

/// A directory only this user reads.
fn private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to protect {}", path.display()))?;
    }
    Ok(())
}

/// Prefix of the work directory of a run, under the system temporary
/// directory.
const WORK_PREFIX: &str = "pqcd-gui-";
/// File of a work directory that names the process it belongs to.
const OWNER_FILE: &str = "owner";
/// A work directory without an owner file (a run of v0.16.0) is removed
/// once it is this old.
const UNOWNED_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// What identifies a running process: its PID and, where the system tells
/// it (Linux), the tick it started at, so that a PID given to another
/// process later is not taken for the owner.
fn process_mark(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The command name is in brackets and may hold spaces and brackets:
        // the fields after it start at the last ')'. Start time is field 22.
        let after = stat.rsplit_once(')')?.1;
        let start = after.split_whitespace().nth(19)?;
        Some(format!("{pid} {start}"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Is the process an owner file names still running? `None` when this
/// system cannot tell.
fn owner_alive(owner: &str) -> Option<bool> {
    let pid: u32 = owner.split_whitespace().next()?.parse().ok()?;
    if !cfg!(target_os = "linux") {
        return None;
    }
    Some(process_mark(pid).is_some_and(|mark| mark == owner.trim()))
}

/// Remove the work directories that runs killed outright left under
/// `temp`: a signal that cannot be caught (`kill -9`, the power going)
/// skips `Drop`, so the files the page had sent stayed on disk. A directory
/// is removed when the process its owner file names is gone, or when it has
/// no owner file and is older than a day. Only real directories of this
/// user with the prefix of a run are touched; `mine` is left alone.
/// Returns how many were removed.
pub(crate) fn sweep_left_behind(temp: &Path, mine: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(temp) else {
        return 0;
    };
    #[cfg(unix)]
    let my_uid = {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(mine) {
            Ok(meta) => meta.uid(),
            Err(_) => return 0,
        }
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let is_run = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(WORK_PREFIX));
        if !is_run || path == mine {
            continue;
        }
        // Not through a link: a link with the prefix is not a run.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != my_uid {
                continue;
            }
        }
        let gone = match std::fs::read_to_string(path.join(OWNER_FILE)) {
            Ok(owner) => owner_alive(&owner) == Some(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => meta
                .modified()
                .ok()
                .and_then(|at| at.elapsed().ok())
                .is_some_and(|age| age >= UNOWNED_MAX_AGE),
            Err(_) => false,
        };
        if gone && std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

impl Drop for Gui {
    /// The files the page sent do not outlive the run, however it ends.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

impl Gui {
    /// The state of a run listening on `port`. Fills in what the command
    /// line left out: the node, faucet and verification page of the network
    /// of the keystore, when this build knows them.
    pub(crate) fn new(config: GuiConfig, port: u16) -> Result<Self> {
        let keystore = config.keystore;
        if let Some(path) = keystore.as_ref().filter(|path| !path.is_file()) {
            bail!("{}: no such keystore", path.display());
        }
        let chain = match &keystore {
            Some(path) => {
                let ks = pqcd::wallet::Keystore::load(path)?;
                Some(String::from_utf8_lossy(&ks.chain_id_bytes()?).into_owned())
            }
            None => None,
        };
        let known = chain
            .as_deref()
            .and_then(pqcd::print::reference::known_base_url);
        let node = config.node.or_else(|| known.map(str::to_string));
        let faucet = config
            .faucet
            .or_else(|| known.map(|base| format!("{base}/faucet")));
        if let Some(path) = &config.genesis {
            viper_evidence::GenesisFile::from_path(path)
                .map_err(|e| anyhow::anyhow!("--genesis {}: {e}", path.display()))?;
        }
        let evidence_dir = match config.evidence_dir {
            Some(dir) => dir,
            None => pqcd::wallet::default_wallet_dir()?.join("evidence"),
        };
        let temp = std::env::temp_dir();
        let work = temp.join(format!("{WORK_PREFIX}{}", random_hex()?));
        private_dir(&work)?;
        if let Some(mark) = process_mark(std::process::id()) {
            std::fs::write(work.join(OWNER_FILE), mark)
                .with_context(|| format!("failed to write in {}", work.display()))?;
        }
        let swept = sweep_left_behind(&temp, &work);
        if swept > 0 {
            eprintln!(
                "pqcd gui: removed {swept} temporary folder(s) left by a run that was killed"
            );
        }
        Ok(Self {
            port,
            token: random_hex()? + &random_hex()?,
            keystore,
            node,
            faucet,
            base_url: config.base_url,
            genesis: config.genesis,
            max_upload: config.max_upload,
            wait_secs: config.wait_secs,
            work,
            evidence_dir,
            inner: Mutex::new(Inner::default()),
        })
    }

    /// The address to open: it carries the token of this run.
    pub(crate) fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#t={}", self.port, self.token)
    }

    /// A new private directory under the files of this run.
    pub(crate) fn new_dir(&self, kind: &str) -> Result<(String, PathBuf)> {
        let id = random_hex()?;
        let dir = self.work.join(kind).join(&id);
        private_dir(&dir)?;
        Ok((id, dir))
    }
}

/// Ask the desktop to open `url`. Best effort: the address is printed too.
fn open_browser(url: &str) {
    let (program, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
        ("open", vec![url])
    } else if cfg!(target_os = "windows") {
        ("cmd", vec!["/C", "start", "", url])
    } else {
        ("xdg-open", vec![url])
    };
    let _ = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Ctrl-C, or the end of the terminal the program runs in (closing its
/// window sends a hang-up; a service manager sends a termination). In each
/// case the server stops and the files of the run are removed.
async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut hangup), Ok(mut terminate)) = (
            signal(SignalKind::hangup()),
            signal(SignalKind::terminate()),
        ) else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = hangup.recv() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// `pqcd gui` — serve the page until Ctrl-C.
pub async fn cmd_gui(args: &[String]) -> Result<()> {
    let mut config = parse_args(args)?;
    if config.keystore.is_none() {
        config.keystore = default_keystore()?;
    }
    // No wallet on this computer and a person at the terminal: make one
    // with them, here, before the page opens (first_run.rs).
    if config.keystore.is_none() && config.setup {
        config.keystore = first_run::first_run()?;
    }
    let open = config.open;
    // Loopback only: the page is for the person at this computer.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", config.port))
        .await
        .with_context(|| format!("failed to listen on 127.0.0.1:{}", config.port))?;
    let port = listener
        .local_addr()
        .context("failed to read the listening port")?
        .port();
    let gui = Arc::new(Gui::new(config, port)?);
    let url = gui.url();

    println!(
        "Viper PQ Chain — graphical interface (pqcd {})",
        env!("CARGO_PKG_VERSION")
    );
    match &gui.keystore {
        Some(path) => println!("wallet: {}", path.display()),
        None => println!(
            "wallet: none (the page verifies and does not seal; make one with `pqcd wallet create`)"
        ),
    }
    match &gui.node {
        Some(node) => println!("node: {node}"),
        None => println!("node: none (give --node <url> to seal and to look attestations up)"),
    }
    println!("evidence files are kept in: {}", gui.evidence_dir.display());
    println!();
    println!("Open this address in the browser of this computer:");
    println!("  {url}");
    println!();
    println!("It answers on this computer only and only while this program runs. Ctrl-C stops it.");
    if open {
        open_browser(&url);
    }

    let work = gui.work.clone();
    let served = axum::serve(listener, api::router(gui))
        .with_graceful_shutdown(stop_requested())
        .await;
    // The files the page sent are not kept: the evidence files are, elsewhere.
    let _ = std::fs::remove_dir_all(&work);
    served.context("the interface stopped on an error")
}

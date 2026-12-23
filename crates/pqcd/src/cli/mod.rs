// SPDX-License-Identifier: BUSL-1.1
//! Bin-only CLI subcommand modules.
//!
//! Reachable only from main.rs's `mod cli;` — the lib (`lib.rs`) does
//! not declare this directory, so nothing here contributes to the
//! `pqcd` library API.

pub mod anchor;
pub mod ceremony;
pub mod cold_storage;
pub mod evidence;
pub mod export;
pub mod faucet;
pub mod gui;
pub mod imprint;
pub mod keygen;
pub mod light;
pub mod lists;
pub mod peer;
pub mod print;
pub mod release;
pub mod renew;
pub mod scitt;
pub mod snapshot;
pub mod validate;
pub mod wallet;

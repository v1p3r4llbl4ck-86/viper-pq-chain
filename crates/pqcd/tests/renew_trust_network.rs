// SPDX-License-Identifier: BUSL-1.1
//! `pqcd renew scan --eu-trust` against the real EU trusted lists. Uses the
//! network (ec.europa.eu and the list of every member state), so it is
//! ignored by default:
//!
//! ```text
//! cargo test -p pqcd --test renew_trust_network -- --ignored --nocapture
//! ```
//!
//! The document is signed by a toy certificate no list knows, which makes
//! the scan read the list of every member state: each must verify against
//! the certificates the list of the lists names for it, with this project's
//! own canonicaliser.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::process::Command;

/// At least this many of the member state lists must be read and verified.
/// A list can be unreachable for a day, or signed in a way that is not
/// implemented (RSASSA-PSS): those are named in the output.
const MIN_LISTS: usize = 24;

#[test]
#[ignore = "uses the network: the real EU trusted lists"]
fn the_real_lists_are_fetched_and_verified() {
    let dir = std::env::temp_dir().join(format!("pqcd-trust-network-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let root = dir.join("documents");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("rogue.p7m"),
        include_bytes!("../../viper-trustlist/tests/fixtures/signed-rogue.p7m"),
    )
    .unwrap();
    let package = dir.join("package");
    let output = Command::new(env!("CARGO_BIN_EXE_pqcd"))
        .args(["renew", "scan"])
        .arg(&root)
        .arg("--out")
        .arg(&package)
        .arg("--eu-trust")
        .arg("--trust-cache")
        .arg(dir.join("cache"))
        .output()
        .expect("spawn pqcd");
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success());

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(package.join("manifest.json")).unwrap()).unwrap();
    let record = &manifest["trust"];
    assert_eq!(record["lotl"]["territory"], "EU");
    assert!(record["lotl"]["sequence_number"].as_u64().unwrap() >= 399);
    assert!(package.join("trust/eu-lotl.xml").is_file());
    let lists = record["lists"].as_array().unwrap();
    for list in lists {
        println!(
            "verified: {} number {} issued {} ({})",
            list["territory"].as_str().unwrap(),
            list["sequence_number"],
            list["issued"].as_str().unwrap(),
            list["signature_algorithm"].as_str().unwrap()
        );
    }
    for failure in record["lists_not_loaded"].as_array().into_iter().flatten() {
        println!(
            "NOT USED: {}: {}",
            failure["territory"].as_str().unwrap(),
            failure["reason"].as_str().unwrap()
        );
    }
    assert!(
        lists.len() >= MIN_LISTS,
        "only {} lists verified",
        lists.len()
    );
    assert!(stdout.contains("rogue.p7m: EU trusted lists: chain-not-trusted"));
    let _ = std::fs::remove_dir_all(&dir);
}

// SPDX-License-Identifier: BUSL-1.1
//! The script of the verification page (`GET /v/{attestation_id}`,
//! specs/print-qr.md) under Node: the SHA-3 it computes in the browser
//! against the values of FIPS 202 and against Node's own SHA-3, the reading
//! of a reference, the batch path, the anchors as displayed.
//!
//! The assertions are in `tools/print-qr/test-verify-js.mjs`, which anyone
//! can run by hand. Here it runs on the script the binary embeds. Without
//! `node` on the PATH the test says so and passes: the build does not
//! depend on Node.

use std::process::Command;

/// `tools/print-qr/test-verify-js.mjs`, from the root of the repository.
fn script() -> String {
    format!(
        "{}/../../tools/print-qr/test-verify-js.mjs",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn node_is_installed() -> bool {
    Command::new("node")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[test]
fn the_script_of_the_page_passes_its_vectors_under_node() {
    if !node_is_installed() {
        eprintln!(
            "skipped: `node` is not installed; run tools/print-qr/test-verify-js.mjs by hand"
        );
        return;
    }
    // The script under test is the one the binary serves, not a copy.
    let dir = std::env::temp_dir().join(format!("pqcd-print-js-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let embedded = dir.join("verify.js");
    std::fs::write(&embedded, pqcd::print::page::SCRIPT).expect("write the script");
    let output = Command::new("node")
        .arg(script())
        .env("VIPER_VERIFY_JS", &embedded)
        .output()
        .expect("run node");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the script of the page failed its tests:\n{stdout}\n{stderr}"
    );
    let checks: usize = stdout
        .trim()
        .strip_prefix("ok: ")
        .and_then(|rest| rest.strip_suffix(" checks"))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("unexpected output: {stdout}"));
    assert!(checks >= 700, "only {checks} checks ran");
}

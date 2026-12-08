// SPDX-License-Identifier: Apache-2.0
//! Checks 39 to 43: the external anchors of the block of the transaction.
//!
//! Everything here is offline. An OpenTimestamps proof is replayed to the
//! Merkle root a Bitcoin block must have; the block itself is the reader's
//! to look up, or to hand in as a header. A time-stamp is checked against
//! the certificate it carries; whether that certificate is the authority's
//! is the reader's to decide, or to settle with a certificate they trust.

use crate::anchor;
use crate::ots::{bitcoin_hex, Attestation, DetachedProof};
use crate::report::{
    AnchorsReport, BitcoinAttestationReport, Check, OtsReport, TsaReport, VerifyError,
};
use crate::types::ExternalAnchors;
use crate::verify::{CheckLog, VerifyOptions};

const NO_ANCHOR: &str = "the file carries no external anchor";

fn fail<T>(check: Check, detail: impl Into<String>) -> Result<T, VerifyError> {
    Err(VerifyError::new(check, detail))
}

/// A time and what gives it.
type Earliest = Option<(u64, String)>;
/// The reports of the time-stamps, how many this build could not check, and
/// the earliest time they give.
type TimeStamps = (Vec<TsaReport>, usize, Earliest);

/// The time-stamps of the file, verified. Returns the reports, how many
/// could not be checked by this build, and the earliest time they give
/// (among the trusted ones when trust was asked for).
#[cfg(feature = "tsa")]
fn check_time_stamps(
    anchors: &ExternalAnchors,
    digest: &[u8; 32],
    options: &VerifyOptions,
    log: &mut CheckLog,
    warnings: &mut Vec<String>,
) -> Result<TimeStamps, VerifyError> {
    use pqc_tsa::token::{hex as token_hex, verify_timestamp, TokenError, Trust};
    use pqc_tsa::ImprintAlg;

    if anchors.tsa.is_empty() {
        if !options.tsa_trusted_certs.is_empty() {
            return fail(
                Check::AnchorsTsaTrust,
                "a trusted time-stamping certificate was given, but the file carries no \
                 time-stamp",
            );
        }
        log.skipped(Check::AnchorsTsa, "no time-stamp in the file");
        log.skipped(Check::AnchorsTsaTrust, "no time-stamp in the file");
        return Ok((Vec::new(), 0, None));
    }
    let asked_trust = !options.tsa_trusted_certs.is_empty();
    let mut reports = Vec::with_capacity(anchors.tsa.len());
    let mut earliest: Option<(u64, String)> = None;
    let mut untrusted: Vec<String> = Vec::new();
    for (i, entry) in anchors.tsa.iter().enumerate() {
        let label = format!("time-stamp {} ({})", i + 1, entry.url);
        let token = verify_timestamp(entry.token.as_slice(), ImprintAlg::Sha256, digest, &[])
            .map_err(|e| VerifyError::new(Check::AnchorsTsa, format!("{label}: {e}")))?;
        let trusted_by = if asked_trust {
            match verify_timestamp(
                entry.token.as_slice(),
                ImprintAlg::Sha256,
                digest,
                &options.tsa_trusted_certs,
            ) {
                Ok(anchored) => match anchored.trust {
                    Trust::Anchored {
                        subject, sha256, ..
                    } => Some(format!("{subject} (sha256 {})", token_hex(&sha256))),
                    Trust::NotChecked => None,
                },
                Err(TokenError::Untrusted(why)) => {
                    untrusted.push(format!("{label}: {why}"));
                    None
                }
                Err(e) => {
                    return fail(Check::AnchorsTsaTrust, format!("{label}: {e}"));
                }
            }
        } else {
            None
        };
        if (!asked_trust || trusted_by.is_some())
            && earliest
                .as_ref()
                .is_none_or(|(unix, _)| token.gen_time_unix < *unix)
        {
            earliest = Some((
                token.gen_time_unix,
                format!("time-stamp of {}", token.signer_subject),
            ));
        }
        reports.push(TsaReport {
            url: entry.url.clone(),
            gen_time: crate::report::unix_seconds_utc(token.gen_time_unix),
            gen_time_unix: token.gen_time_unix,
            signature_valid: true,
            signature_algorithm: token.signature_algorithm,
            signer_subject: token.signer_subject,
            signer_issuer: token.signer_issuer,
            signer_cert_sha256: token_hex(&token.signer_cert_sha256),
            serial: token.serial,
            policy: token.policy,
            trusted_by,
        });
    }
    log.passed_with(
        Check::AnchorsTsa,
        format!("{} time-stamp(s)", reports.len()),
    );
    if asked_trust {
        let trusted = reports.iter().filter(|r| r.trusted_by.is_some()).count();
        if trusted == 0 {
            return fail(
                Check::AnchorsTsaTrust,
                format!(
                    "no time-stamp leads to a trusted certificate: {}",
                    untrusted.join("; ")
                ),
            );
        }
        for why in untrusted {
            warnings.push(format!(
                "not under a trusted certificate, not counted: {why}"
            ));
        }
        log.passed_with(
            Check::AnchorsTsaTrust,
            format!("{trusted} of {} time-stamp(s)", reports.len()),
        );
    } else {
        log.skipped(
            Check::AnchorsTsaTrust,
            "no trusted certificate given: each time-stamp is checked against the certificate \
             inside it",
        );
    }
    Ok((reports, 0, earliest))
}

#[cfg(not(feature = "tsa"))]
fn check_time_stamps(
    anchors: &ExternalAnchors,
    _digest: &[u8; 32],
    options: &VerifyOptions,
    log: &mut CheckLog,
    warnings: &mut Vec<String>,
) -> Result<TimeStamps, VerifyError> {
    if !options.tsa_trusted_certs.is_empty() {
        return fail(
            Check::AnchorsTsaTrust,
            "a trusted time-stamping certificate was given, but this build cannot verify \
             time-stamps (feature `tsa` is off)",
        );
    }
    let why = if anchors.tsa.is_empty() {
        "no time-stamp in the file"
    } else {
        warnings.push(format!(
            "{} time-stamp(s) in the file were NOT checked: this build cannot verify them",
            anchors.tsa.len()
        ));
        "this build cannot verify time-stamps (feature `tsa` is off)"
    };
    log.skipped(Check::AnchorsTsa, why);
    log.skipped(Check::AnchorsTsaTrust, why);
    Ok((Vec::new(), anchors.tsa.len(), None))
}

/// Check the `anchors` section against the block of the transaction
/// (`height`, `block_hash`: both already authenticated by the quorum).
pub(crate) fn check_anchors(
    anchors: Option<&ExternalAnchors>,
    fork_digest: &[u8; 4],
    height: u64,
    block_hash: &[u8; 32],
    options: &VerifyOptions,
    log: &mut CheckLog,
    warnings: &mut Vec<String>,
) -> Result<Option<AnchorsReport>, VerifyError> {
    let Some(anchors) = anchors else {
        if !options.bitcoin_headers.is_empty() {
            return fail(
                Check::AnchorsBitcoinHeader,
                format!("a Bitcoin block header was given, but {NO_ANCHOR}"),
            );
        }
        if !options.tsa_trusted_certs.is_empty() {
            return fail(
                Check::AnchorsTsaTrust,
                format!("a trusted time-stamping certificate was given, but {NO_ANCHOR}"),
            );
        }
        for check in [
            Check::AnchorsWindow,
            Check::AnchorsOts,
            Check::AnchorsBitcoinHeader,
            Check::AnchorsTsa,
            Check::AnchorsTsaTrust,
        ] {
            log.skipped(check, NO_ANCHOR);
        }
        return Ok(None);
    };

    // ── 39. The block leads to the digest of the window ─────────────────────
    if anchors.ots.is_empty() && anchors.tsa.is_empty() {
        return fail(
            Check::AnchorsWindow,
            "the anchors section holds neither an OpenTimestamps proof nor a time-stamp",
        );
    }
    let path: Vec<[u8; 32]> = anchors
        .path
        .iter()
        .map(|hash| {
            hash.to_array::<32>().ok_or_else(|| {
                VerifyError::new(
                    Check::AnchorsWindow,
                    format!(
                        "a hash of the path must be 32 bytes, got {}",
                        hash.as_slice().len()
                    ),
                )
            })
        })
        .collect::<Result<_, _>>()?;
    let root = anchor::root_from_path(
        anchors.first_height,
        anchors.last_height,
        height,
        block_hash,
        &path,
    )
    .map_err(|e| VerifyError::new(Check::AnchorsWindow, e))?;
    let digest = anchor::window_digest(
        fork_digest,
        anchors.first_height,
        anchors.last_height,
        &root,
    );
    log.passed_with(
        Check::AnchorsWindow,
        format!(
            "blocks {} to {}, digest {}",
            anchors.first_height,
            anchors.last_height,
            hex::encode(digest)
        ),
    );

    // ── 40, 41. OpenTimestamps proofs, and the Bitcoin headers given ────────
    let mut header_used = vec![false; options.bitcoin_headers.len()];
    let mut ots_reports = Vec::with_capacity(anchors.ots.len());
    let mut earliest: Option<(u64, String)> = None;
    for (i, entry) in anchors.ots.iter().enumerate() {
        let label = format!("proof {} ({})", i + 1, entry.calendar);
        let proof = DetachedProof::parse(entry.proof.as_slice())
            .map_err(|e| VerifyError::new(Check::AnchorsOts, format!("{label}: {e}")))?;
        if proof.digest != digest {
            return fail(
                Check::AnchorsOts,
                format!(
                    "{label}: it is a proof of {}, the digest of the window is {}",
                    hex::encode(proof.digest),
                    hex::encode(digest)
                ),
            );
        }
        let mut bitcoin = Vec::new();
        let mut pending = Vec::new();
        for (msg, attestation) in proof.timestamp.all_attestations() {
            match attestation {
                Attestation::Bitcoin { height: btc_height } => {
                    let Ok(merkle_root) = <[u8; 32]>::try_from(msg) else {
                        return fail(
                            Check::AnchorsOts,
                            format!(
                                "{label}: the Bitcoin attestation is about {} bytes, a Merkle \
                                 root is 32",
                                msg.len()
                            ),
                        );
                    };
                    let mut report = BitcoinAttestationReport {
                        height: *btc_height,
                        merkle_root: bitcoin_hex(&merkle_root),
                        header_checked: false,
                        block_hash: None,
                        block_time_unix: None,
                    };
                    for (header, used) in options.bitcoin_headers.iter().zip(&mut header_used) {
                        if header.merkle_root() != merkle_root {
                            continue;
                        }
                        header.check_proof_of_work().map_err(|e| {
                            VerifyError::new(
                                Check::AnchorsBitcoinHeader,
                                format!("the header given for Bitcoin block {btc_height}: {e}"),
                            )
                        })?;
                        *used = true;
                        report.header_checked = true;
                        report.block_hash = Some(bitcoin_hex(&header.block_hash()));
                        report.block_time_unix = Some(header.time());
                        if earliest
                            .as_ref()
                            .is_none_or(|(unix, _)| header.time() < *unix)
                        {
                            earliest = Some((header.time(), format!("Bitcoin block {btc_height}")));
                        }
                    }
                    bitcoin.push(report);
                }
                Attestation::Pending { uri } => pending.push(uri.clone()),
                Attestation::Unknown { .. } => {}
            }
        }
        if bitcoin.is_empty() && pending.is_empty() {
            return fail(
                Check::AnchorsOts,
                format!("{label}: the proof ends in no attestation this verifier reads"),
            );
        }
        ots_reports.push(OtsReport {
            calendar: entry.calendar.clone(),
            status: if bitcoin.is_empty() {
                "pending"
            } else {
                "complete"
            },
            bitcoin,
            pending,
        });
    }
    let complete = ots_reports
        .iter()
        .filter(|r| r.status == "complete")
        .count();
    if anchors.ots.is_empty() {
        log.skipped(Check::AnchorsOts, "no OpenTimestamps proof in the file");
    } else {
        log.passed_with(
            Check::AnchorsOts,
            format!(
                "{} proof(s): {complete} complete, {} pending",
                ots_reports.len(),
                ots_reports.len() - complete
            ),
        );
    }
    if let Some((header, _)) = options
        .bitcoin_headers
        .iter()
        .zip(&header_used)
        .find(|(_, used)| !**used)
    {
        let expected: Vec<String> = ots_reports
            .iter()
            .flat_map(|r| &r.bitcoin)
            .map(|b| format!("{} (block {})", b.merkle_root, b.height))
            .collect();
        return fail(
            Check::AnchorsBitcoinHeader,
            format!(
                "the header given (block hash {}) has Merkle root {}; {}",
                bitcoin_hex(&header.block_hash()),
                bitcoin_hex(&header.merkle_root()),
                if expected.is_empty() {
                    "no proof of this file ends in a Bitcoin block yet (still pending)".to_string()
                } else {
                    format!("the proofs of this file end in {}", expected.join(", "))
                }
            ),
        );
    }
    if options.bitcoin_headers.is_empty() {
        log.skipped(
            Check::AnchorsBitcoinHeader,
            if complete > 0 {
                "no Bitcoin block header given: look the block up, or give its header"
            } else {
                "no Bitcoin block header given"
            },
        );
    } else {
        log.passed_with(
            Check::AnchorsBitcoinHeader,
            "Merkle root and proof of work; that the header is in the Bitcoin chain is not \
             checked",
        );
    }

    // ── 42, 43. Time-stamps ─────────────────────────────────────────────────
    let (tsa_reports, tsa_unchecked, earliest_tsa) =
        check_time_stamps(anchors, &digest, options, log, warnings)?;
    if let Some((unix, source)) = earliest_tsa {
        if earliest.as_ref().is_none_or(|(e, _)| unix < *e) {
            earliest = Some((unix, source));
        }
    }

    Ok(Some(AnchorsReport {
        first_height: anchors.first_height,
        last_height: anchors.last_height,
        window_root: hex::encode(root),
        digest: hex::encode(digest),
        ots: ots_reports,
        tsa: tsa_reports,
        tsa_unchecked,
        existed_before_unix: earliest.as_ref().map(|(unix, _)| *unix),
        existed_before_source: earliest.map(|(_, source)| source),
    }))
}

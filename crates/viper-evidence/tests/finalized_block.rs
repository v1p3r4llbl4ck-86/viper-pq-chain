// SPDX-License-Identifier: Apache-2.0
//! A block proven final from the genesis, as a node that starts from a
//! snapshot checks it (G-09): real blocks of `viper-testnet-7`, taken from
//! the release proof of v0.26.1.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use viper_evidence::{parse_evidence, verify_finalized_block};

const PROOF: &[u8] = include_bytes!("fixtures/testnet7-release-v0.26.1-pqcd.proof.json");

#[test]
fn the_state_block_of_a_real_proof_is_final_from_the_genesis() {
    let evidence = parse_evidence(PROOF).unwrap();
    let block = &evidence.state.block;
    let finalized =
        verify_finalized_block(&evidence.network, &evidence.handoffs, block).expect("final");
    assert_eq!(finalized.height, block.header.height);
    assert_eq!(
        hex::encode(finalized.state_root),
        hex::encode(block.header.state_root.as_slice())
    );
    // The block of the transaction too, under the set in force there.
    let inclusion = &evidence.inclusion.block;
    let handoffs_before: Vec<_> = evidence
        .handoffs
        .iter()
        .filter(|h| h.block.header.height < inclusion.header.height)
        .cloned()
        .collect();
    verify_finalized_block(&evidence.network, &handoffs_before, inclusion).expect("final");
}

#[test]
fn a_block_with_another_state_root_or_fewer_signatures_is_not_final() {
    let evidence = parse_evidence(PROOF).unwrap();
    let mut forged = evidence.state.block.clone();
    let mut root = forged.header.state_root.as_slice().to_vec();
    root[0] ^= 1;
    forged.header.state_root = root.into();
    assert!(verify_finalized_block(&evidence.network, &evidence.handoffs, &forged).is_err());

    let mut thin = evidence.state.block.clone();
    thin.commit_signatures.truncate(1);
    assert!(verify_finalized_block(&evidence.network, &evidence.handoffs, &thin).is_err());
}

#[test]
fn another_genesis_does_not_make_the_block_final() {
    let evidence = parse_evidence(PROOF).unwrap();
    // testnet-7 was born with one validator; the other three joined by
    // validator-set changes. Another key for that one is another genesis.
    let mut anchor = evidence.network.clone();
    anchor.genesis_validators[0].consensus_pk.0[0] ^= 1;
    assert!(verify_finalized_block(&anchor, &evidence.handoffs, &evidence.state.block).is_err());
}

# libp2p-identity 0.3.1, with one more key type

Upstream (<https://github.com/libp2p/rust-libp2p>, MIT) plus ML-DSA-65 identity
keys, behind the feature `ml-dsa-65` (ADR-079):

- `src/ml_dsa65.rs` is new;
- `src/keypair.rs`, `src/lib.rs`, `src/error.rs` and `src/generated/keys_proto.rs`
  have one more variant in each enum. The number of the key type in the protobuf is
  `0x1211`; the libp2p specification assigns none.

Everything else is the published crate, without its tests, benches and examples.
Goes away when libp2p has a post-quantum identity key of its own (KNOWN-ISSUES V-08).

# libp2p-tls 0.7.0, with ML-DSA-65 certificates

Upstream (<https://github.com/libp2p/rust-libp2p>, MIT) plus what an ML-DSA-65
identity needs (ADR-079). With an Ed25519 identity nothing changes.

- `src/certificate.rs`: a host with an ML-DSA-65 identity generates an ML-DSA-65
  certificate key; a certificate that carries such an identity on any other key is
  refused; `rcgen` is 0.14, for ML-DSA.
- `src/verifier.rs`: the ML-DSA-65 signature scheme; an identity marked
  `post_quantum_only` accepts only peers with an ML-DSA-65 identity.
- `src/lib.rs`: such an identity offers no key exchange but X25519MLKEM768.

Goes away together with `vendor/libp2p-identity` (KNOWN-ISSUES V-08).

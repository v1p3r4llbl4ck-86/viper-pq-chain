// SPDX-License-Identifier: BUSL-1.1
//! Tests for `ceremony`.
//!
//! Extracted from `ceremony.rs` 2026-05-10. `use super::*;`
//! brings every private item from the parent module into scope.

use super::*;

#[test]
fn chain_id_hex_round_trips_through_hex_decode() {
    let hex = compute_chain_id_hex("viper-pq-1");
    assert_eq!(hex, "76697065722d70712d31");
    assert_eq!(hex::decode(&hex).unwrap(), b"viper-pq-1");
}

#[test]
fn chain_id_hex_kind_test() {
    // Sanity for the kind smoke chain_id used in the 2026-05-05
    // session — pin so a future refactor cannot silently break it.
    assert_eq!(
        compute_chain_id_hex("viper-pq-kind-test"),
        "76697065722d70712d6b696e642d74657374"
    );
}

#[test]
fn derive_validator_entry_is_deterministic_for_same_seed_and_chain() {
    let seed = [0x42u8; 32];
    let chain = b"viper-pq-test";
    let v1 = derive_validator_entry("v1".into(), chain, &seed, AlgId::MlDsa65).unwrap();
    let v2 = derive_validator_entry("v1".into(), chain, &seed, AlgId::MlDsa65).unwrap();
    assert_eq!(v1.address_hex, v2.address_hex);
    assert_eq!(v1.public_key_hex, v2.public_key_hex);
}

#[test]
fn derive_validator_entry_is_chain_id_bound_per_adr_053_t1_3() {
    // §T1.3 — the same seed under different chain_ids MUST produce
    // different addresses (cross-chain replay protection).
    let seed = [0x42u8; 32];
    let v_a = derive_validator_entry("v".into(), b"chain-a", &seed, AlgId::MlDsa65).unwrap();
    let v_b = derive_validator_entry("v".into(), b"chain-b", &seed, AlgId::MlDsa65).unwrap();
    assert_ne!(
        v_a.address_hex, v_b.address_hex,
        "ADR-053 §T1.3 binding violated: same seed → same address across chains"
    );
    // Public-key bytes are derived from the seed alone (no chain_id),
    // so they DO match across chains — that's correct, the chain
    // binding lives in the address tag, not the keypair.
    assert_eq!(v_a.public_key_hex, v_b.public_key_hex);
}

#[test]
fn generate_seeds_emits_n_distinct_seeds() {
    let seeds = generate_seeds(8);
    assert_eq!(seeds.len(), 8);
    // Probability of collision under OS CSPRNG is 2^-256 — the
    // assertion is effectively a tautology, but it pins the call
    // site against accidental "fill all from a constant" regression.
    let mut sorted: Vec<[u8; 32]> = seeds.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 8);
}

#[test]
fn ceremony_values_have_expected_top_level_keys() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-ceremony-test".into(),
        validators: 3,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (values, validators, _) = generate_ceremony_values(&cfg).unwrap();
    assert_eq!(validators.len(), 3);
    // Top-level Helm keys the chart consumes.
    for key in ["image", "chain", "chainNode", "notary", "kubernetes"] {
        assert!(values.get(key).is_some(), "missing top-level key: {key}");
    }
    // chain.genesis.inline must round-trip via JSON parse — the
    // chart hands it verbatim to a ConfigMap, so a malformed string
    // would only surface at `kubectl apply` time.
    let genesis_inline = values["chain"]["genesis"]["inline"].as_str().unwrap();
    let _: serde_json::Value =
        serde_json::from_str(genesis_inline).expect("genesis.inline must be valid JSON");
    // Per-role node.json is emitted under chainNode.<role>.config.nodeJson.
    for role in ["validator", "sentry", "full", "rpc", "archive", "bootnode"] {
        let node_json = values["chainNode"][role]["config"]["nodeJson"]
            .as_str()
            .unwrap_or_else(|| panic!("role {role} missing nodeJson"));
        let parsed: serde_json::Value = serde_json::from_str(node_json)
            .unwrap_or_else(|e| panic!("role {role} nodeJson invalid JSON: {e}"));
        // Required fields the binary refuses to start without.
        assert!(
            parsed.get("chain_id_hex").is_some(),
            "{role}: chain_id_hex missing"
        );
        assert!(
            parsed.get("fee_params").is_some(),
            "{role}: fee_params missing"
        );
        assert!(parsed.get("devnet").is_some(), "{role}: devnet missing");
        assert!(
            parsed["devnet"]["validators"].as_array().is_some(),
            "{role}: devnet.validators[] missing"
        );
        assert!(
            parsed["devnet"]["proposer_address_hex"].is_string(),
            "{role}: devnet.proposer_address_hex missing"
        );
    }
}

#[test]
fn build_secrets_manifest_emits_validator_consensus_secret() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-test".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (_values, validators, salts) = generate_ceremony_values(&cfg).unwrap();
    let yaml = build_secrets_manifest(&cfg, "viper", &validators, &salts).unwrap();
    assert!(yaml.contains("kind: Secret"));
    assert!(yaml.contains("name: viper-validator-1-consensus"));
    assert!(yaml.contains("consensus_seed:"));
    assert!(yaml.contains(&validators[0].commit_seed_hex));
    // No deploy token → no dockerconfigjson Secret.
    assert!(!yaml.contains("dockerconfigjson"));
}

#[test]
fn build_secrets_manifest_appends_dockerconfigjson_for_deploy_token() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-test".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: Some(DeployToken {
            registry: "registry.example.com".into(),
            username: "gitlab+deploy-token-k8s".into(),
            password: "abc123token".into(),
        }),
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (_values, validators, salts) = generate_ceremony_values(&cfg).unwrap();
    let yaml = build_secrets_manifest(&cfg, "viper", &validators, &salts).unwrap();
    assert!(yaml.contains("kubernetes.io/dockerconfigjson"));
    assert!(yaml.contains("name: viper-registry-pull"));
    // The decoded `.dockerconfigjson` should round-trip back to the
    // original creds — pin so a refactor to base64-encoding can't
    // silently corrupt the auth blob.
    let line = yaml
        .lines()
        .find(|l| l.contains(".dockerconfigjson:"))
        .expect(".dockerconfigjson line missing");
    let b64 = line
        .split_once(": ")
        .map(|(_, v)| v.trim())
        .expect("malformed yaml line");
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(
        parsed["auths"]["registry.example.com"]["username"],
        "gitlab+deploy-token-k8s"
    );
}

#[test]
fn libp2p_wires_validator_multiaddr_into_sentry_and_full_bootstrap_peers() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-libp2p-test".into(),
        validators: 3,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "alfa".into(),
        namespace: "beta".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (values, _, identity_salts) = generate_ceremony_values(&cfg).unwrap();
    // G-01: every role's node.json carries its own libp2p / KEM salts and the
    // PeerIds the ceremony bakes into bootstrap lists are derived WITH them.
    let salt_of = |role: &str| -> [u8; 32] {
        let entry = identity_salts
            .iter()
            .find(|s| s.role.as_str() == role)
            .unwrap_or_else(|| panic!("{role}: identity salts"));
        assert_eq!(
            entry.libp2p_seed_salt_hex.len(),
            64,
            "{role}: 32-byte libp2p salt"
        );
        assert_eq!(
            entry.kem_seed_salt_hex.len(),
            64,
            "{role}: 32-byte KEM salt"
        );
        assert_ne!(entry.libp2p_seed_salt_hex, entry.kem_seed_salt_hex);
        // The salts live in Secrets, never in node.json (a ConfigMap), and
        // the values point every role at its Secret.
        let node_json = values["chainNode"][role]["config"]["nodeJson"]
            .as_str()
            .unwrap();
        assert!(
            !node_json.contains("seed_salt_hex"),
            "{role}: node.json carries no salt"
        );
        assert_eq!(
            values["chainNode"][role]["identitySalts"]["secretName"].as_str(),
            Some(entry.secret_name.as_str()),
            "{role}: identitySalts.secretName"
        );
        assert_eq!(
            entry.secret_name,
            format!("alfa-viper-pq-chain-pqcd-{role}-identity")
        );
        hex::decode(&entry.libp2p_seed_salt_hex)
            .unwrap()
            .try_into()
            .unwrap()
    };
    assert_ne!(
        salt_of("validator"),
        salt_of("sentry"),
        "salts differ per role"
    );
    // ADR-069 §3: the validator pod's node_id is its pod name.
    let expected_validator_peer_id = crate::p2p::deterministic_peer_id(
        "alfa-viper-pq-chain-pqcd-validator-0",
        Some(&salt_of("validator")),
    )
    .to_string();
    let expected_multiaddr = format!(
        "/dns4/alfa-viper-pq-chain-pqcd-validator-headless.beta.svc.cluster.local/tcp/26656/p2p/{expected_validator_peer_id}"
    );

    let expected_quic_multiaddr =
        expected_multiaddr.replacen("/tcp/26656/", "/udp/26656/quic-v1/", 1);

    // ADR-069 §4: sentries dial the validator; full / rpc / archive /
    // bootnode dial the sentries. ADR-041: every peer appears twice, QUIC
    // (primary) first, then its TCP/TLS fallback.
    let expected_sentry_multiaddrs: Vec<String> = (0..2)
        .flat_map(|i| {
            let pod = format!("alfa-viper-pq-chain-pqcd-sentry-{i}");
            let pid = crate::p2p::deterministic_peer_id(&pod, Some(&salt_of("sentry")));
            let host = format!(
                "/dns4/{pod}.alfa-viper-pq-chain-pqcd-sentry-headless.beta.svc.cluster.local"
            );
            [
                format!("{host}/udp/26656/quic-v1/p2p/{pid}"),
                format!("{host}/tcp/26656/p2p/{pid}"),
            ]
        })
        .collect();
    for role in ["full", "rpc", "archive", "bootnode"] {
        let node_json = values["chainNode"][role]["config"]["nodeJson"]
            .as_str()
            .unwrap_or_else(|| panic!("{role}: nodeJson"));
        let parsed: serde_json::Value = serde_json::from_str(node_json).unwrap();
        let bootstrap: Vec<&str> = parsed["libp2p"]["bootstrap_peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            bootstrap, expected_sentry_multiaddrs,
            "{role}: dials the sentries"
        );
        assert!(
            parsed["libp2p"]["public_listen"].is_string(),
            "{role}: public_listen"
        );
        assert_eq!(parsed["devnet"]["role"].as_str(), Some(role));
    }
    let role = "sentry";
    {
        let node_json = values["chainNode"][role]["config"]["nodeJson"]
            .as_str()
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(node_json).unwrap();
        assert_eq!(
            parsed["libp2p"]["enable"].as_bool(),
            Some(true),
            "{role}: libp2p.enable must be true"
        );
        let bootstrap = parsed["libp2p"]["bootstrap_peers"]
            .as_array()
            .unwrap_or_else(|| panic!("{role}: bootstrap_peers must be array"));
        assert_eq!(
            bootstrap.len(),
            2,
            "{role}: the validator, over QUIC and over TCP"
        );
        assert_eq!(
            bootstrap[0].as_str(),
            Some(expected_quic_multiaddr.as_str()),
            "{role}: QUIC first; binds release-name + namespace + PeerId"
        );
        assert_eq!(
            bootstrap[1].as_str(),
            Some(expected_multiaddr.as_str()),
            "{role}: TCP/TLS fallback second"
        );
        assert_eq!(
            parsed["libp2p"]["quic_enabled"].as_bool(),
            Some(true),
            "{role}: QUIC on"
        );
    }
    // sentry uses vfn_listen, full uses public_listen, validator uses
    // validator_listen — three distinct ADR-041 §3 binding fields.
    let validator_node = values["chainNode"]["validator"]["config"]["nodeJson"]
        .as_str()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(validator_node).unwrap();
    assert!(
        v["libp2p"]["validator_listen"].is_string(),
        "validator: validator_listen field present"
    );
    assert!(
        v["libp2p"]["bootstrap_peers"]
            .as_array()
            .unwrap()
            .is_empty(),
        "validator: empty bootstrap_peers (sentries dial *to* it)"
    );
}

#[test]
fn deploy_token_emits_pull_secret_block() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-test".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: Some(DeployToken {
            registry: "registry.example.com".into(),
            username: "gitlab+deploy-token-k8s".into(),
            password: "abc123token".into(),
        }),
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (values, _, _identity_salts) = generate_ceremony_values(&cfg).unwrap();
    let pull_secrets = values["image"]["pullSecrets"].as_array().unwrap();
    assert_eq!(pull_secrets.len(), 1);
    assert_eq!(pull_secrets[0]["name"], "viper-registry-pull");
    let secrets = values["kubernetes"]["secrets"].as_array().unwrap();
    // Validator consensus secret + registry pull secret = 2 entries.
    assert_eq!(secrets.len(), 2);
    let registry_secret = secrets
        .iter()
        .find(|s| s["name"] == "viper-registry-pull")
        .expect("registry pull secret missing");
    assert_eq!(registry_secret["type"], "kubernetes.io/dockerconfigjson");
}

#[test]
fn build_secrets_manifest_emits_one_identity_secret_per_role() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-test".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/example".into(),
        image_tag: "main".into(),
        release_name: "alfa".into(),
        namespace: "beta".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (_values, validators, salts) = generate_ceremony_values(&cfg).unwrap();
    assert_eq!(salts.len(), 6);
    let yaml = build_secrets_manifest(&cfg, "beta", &validators, &salts).unwrap();
    for role in ["validator", "sentry", "full", "rpc", "archive", "bootnode"] {
        assert!(
            yaml.contains(&format!("name: alfa-viper-pq-chain-pqcd-{role}-identity")),
            "{role}: identity Secret"
        );
    }
    assert_eq!(yaml.matches("libp2p_seed_salt_hex: ").count(), 6);
    assert_eq!(yaml.matches("kem_seed_salt_hex: ").count(), 6);
    let mut all: Vec<&str> = salts
        .iter()
        .flat_map(|s| {
            [
                s.libp2p_seed_salt_hex.as_str(),
                s.kem_seed_salt_hex.as_str(),
            ]
        })
        .collect();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), 12, "every salt is distinct");
}

#[test]
fn service_accounts_land_in_every_node_json_with_the_chain_derived_address() {
    // 2026-08-25: the notary (and any other operator service) needs a funded
    // genesis account with its own key — after genesis nothing can create one
    // with a balance on a tokenless network.
    let seed = [0x51u8; 32];
    let pk = ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).unwrap();
    let faucet_pk = ml_dsa_public_key_from_seed(AlgId::MlDsa65, &[0x52u8; 32]).unwrap();
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-ceremony-test".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![
            ServiceAccount {
                label: "notary".into(),
                public_key_hex: hex::encode(&pk),
                balance: None,
            },
            ServiceAccount {
                label: "faucet".into(),
                public_key_hex: hex::encode(&faucet_pk),
                balance: Some(1_000_000_000_000_000),
            },
        ],
        validator_addresses: Vec::new(),
    };
    let faucet_address = hex::encode(derive_address(
        b"viper-pq-ceremony-test",
        AlgId::MlDsa65,
        &faucet_pk,
    ));
    let (values, validators, _) = generate_ceremony_values(&cfg).unwrap();
    let expected = hex::encode(derive_address(
        b"viper-pq-ceremony-test",
        AlgId::MlDsa65,
        &pk,
    ));
    assert_ne!(expected, validators[0].address_hex);
    for role in ["validator", "sentry", "full", "rpc", "archive", "bootnode"] {
        let parsed: serde_json::Value = serde_json::from_str(
            values["chainNode"][role]["config"]["nodeJson"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let accounts = parsed["genesis_accounts"].as_array().unwrap();
        assert_eq!(accounts.len(), 3, "{role}: validator + service accounts");
        // A service account may carry its own genesis balance (a faucet).
        let faucet = accounts
            .iter()
            .find(|a| a["address_hex"] == faucet_address)
            .unwrap_or_else(|| panic!("{role}: faucet account missing"));
        assert_eq!(
            faucet["balance"],
            serde_json::json!(1_000_000_000_000_000u128),
            "{role}"
        );
        let acc = accounts
            .iter()
            .find(|a| a["address_hex"] == expected)
            .unwrap_or_else(|| panic!("{role}: service account missing"));
        assert_eq!(
            acc["balance"],
            serde_json::json!(1_000_000_000u128),
            "{role}"
        );
        assert_eq!(acc["nonce"], 0, "{role}");
        let key = &acc["keys"][0];
        assert_eq!(key["pk_hex"].as_str().unwrap(), hex::encode(&pk), "{role}");
        assert_eq!(key["alg_id"], 2, "{role}");
        assert_eq!(key["status"], "active", "{role}");
        // VAULT | ATTESTATION | KEY_MGMT — no governance for a service key.
        assert_eq!(key["allowed_tx_types"], 7, "{role}");
    }
    let summary = values["_service_accounts"].as_array().unwrap();
    assert_eq!(summary.len(), 2);
    assert_eq!(summary[0]["label"], "notary");
    assert_eq!(summary[1]["label"], "faucet");
    assert_eq!(summary[1]["address_hex"], faucet_address);
    assert_eq!(summary[0]["address_hex"], expected);
}

#[test]
fn a_service_account_with_a_malformed_public_key_is_rejected() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-ceremony-test".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![ServiceAccount {
            label: "broken".into(),
            public_key_hex: "abcd".into(),
            balance: None,
        }],
        validator_addresses: Vec::new(),
    };
    let err = generate_ceremony_values(&cfg).unwrap_err().to_string();
    assert!(err.contains("broken"), "{err}");
}

/// A validator's signing seed reaches the validator role only. Every other
/// role's node.json is a ConfigMap (or a config handed to the public) and
/// verifies commits with the public keys alone.
#[test]
fn only_the_validator_node_json_carries_signing_seeds() {
    let cfg = CeremonyConfig {
        chain_id: "viper-seed-scope-test".into(),
        validators: 2,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "alfa".into(),
        namespace: "beta".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (values, _, _) = generate_ceremony_values(&cfg).unwrap();
    for role in ["sentry", "full", "rpc", "archive", "bootnode"] {
        let node_json = values["chainNode"][role]["config"]["nodeJson"]
            .as_str()
            .unwrap_or_else(|| panic!("{role}: nodeJson"));
        assert!(
            !node_json.contains("commit_seed_hex"),
            "{role}: node.json must not carry a validator seed"
        );
        let parsed: serde_json::Value = serde_json::from_str(node_json).unwrap();
        assert_eq!(
            parsed["devnet"]["validators"].as_array().unwrap().len(),
            2,
            "{role}: still lists every validator (public keys)"
        );
    }
    let validator = values["chainNode"]["validator"]["config"]["nodeJson"]
        .as_str()
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(validator).unwrap();
    let entries = parsed["devnet"]["validators"].as_array().unwrap();
    assert!(
        entries[0].get("commit_seed_hex").is_none(),
        "the first validator's seed travels only in the consensus Secret"
    );
    assert!(
        entries[1].get("commit_seed_hex").is_some(),
        "a validator with no Secret of its own keeps its seed in node.json"
    );
}

#[test]
fn ceremony_turns_notary_routes_off_on_every_role() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-ceremony-test".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (values, _, _) = generate_ceremony_values(&cfg).unwrap();
    let roles = values["chainNode"].as_object().unwrap();
    let mut checked = 0;
    for (role, entry) in roles {
        let Some(node_json) = entry["config"]["nodeJson"].as_str() else {
            continue;
        };
        let parsed: serde_json::Value = serde_json::from_str(node_json).unwrap();
        assert_eq!(
            parsed["api"]["expose_notary_routes"].as_bool(),
            Some(false),
            "{role}: notary routes must be off"
        );
        checked += 1;
    }
    assert!(checked > 0, "no role carried a nodeJson");
}

/// Every generated node.json names `libp2p.external_addrs` (ADR-106), and
/// parses as a node config whose peering knobs are all defaults.
#[test]
fn every_role_names_external_addrs_and_loads_with_default_peering() {
    let cfg = CeremonyConfig {
        chain_id: "viper-pq-ceremony-ext".into(),
        validators: 1,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (values, _, _) = generate_ceremony_values(&cfg).unwrap();
    let roles = values["chainNode"].as_object().unwrap();
    let mut checked = 0;
    for (role, entry) in roles {
        let Some(node_json) = entry["config"]["nodeJson"].as_str() else {
            continue;
        };
        let parsed: serde_json::Value = serde_json::from_str(node_json).unwrap();
        assert!(
            parsed["libp2p"]["external_addrs"].is_array(),
            "{role}: libp2p.external_addrs missing"
        );
        let l: crate::node::Libp2pConfig =
            serde_json::from_value(parsed["libp2p"].clone()).unwrap();
        assert_eq!(l.peering, Default::default(), "{role}");
        checked += 1;
    }
    assert!(checked > 0, "no role carried a nodeJson");
}

/// `--idle-block-interval-ms` reaches every role's node.json, and is absent
/// when not asked for (the node's default: a block at every tick).
#[test]
fn idle_heartbeat_is_written_to_every_role_only_when_set() {
    let devnet_of = |values: &serde_json::Value, role: &str| -> serde_json::Value {
        let raw = values["chainNode"][role]["config"]["nodeJson"]
            .as_str()
            .unwrap_or_else(|| panic!("{role} nodeJson"));
        serde_json::from_str::<serde_json::Value>(raw).expect("node.json parses")["devnet"].clone()
    };
    let mut cfg = CeremonyConfig {
        chain_id: "viper-heartbeat-test".into(),
        validators: 1,
        block_time_ms: 6000,
        idle_block_interval_ms: Some(60_000),
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: Vec::new(),
    };
    let (with, _, _) = generate_ceremony_values(&cfg).expect("ceremony");
    for role in ["validator", "sentry", "full"] {
        assert_eq!(
            devnet_of(&with, role)["idle_block_interval_ms"],
            serde_json::json!(60_000),
            "{role}"
        );
    }
    cfg.idle_block_interval_ms = None;
    let (without, _, _) = generate_ceremony_values(&cfg).expect("ceremony");
    for role in ["validator", "sentry", "full"] {
        assert!(
            devnet_of(&without, role)
                .get("idle_block_interval_ms")
                .is_none(),
            "{role}"
        );
    }
}

fn per_validator_cfg(addresses: &[&str]) -> CeremonyConfig {
    CeremonyConfig {
        chain_id: "viper-pq-ceremony-test".into(),
        validators: addresses.len() as u32,
        block_time_ms: 500,
        idle_block_interval_ms: None,
        genesis_balance: 1_000_000_000,
        image_repository: "ghcr.io/v1p3r4llbl4ck-86".into(),
        image_tag: "main".into(),
        release_name: "viper-test".into(),
        namespace: "viper".into(),
        deploy_token: None,
        service_accounts: vec![],
        validator_addresses: addresses.iter().map(|a| a.to_string()).collect(),
    }
}

/// One node per validator: each `node.json` holds its own signing seed and
/// no other, the same genesis as the rest, and the others as bootstrap
/// peers under the PeerId their own file gives them.
#[test]
fn each_validator_node_holds_its_own_seed_and_no_other() {
    let cfg = per_validator_cfg(&[
        "10.0.0.1",
        "10.0.0.2:36656",
        "val3.example.org",
        "[2001:db8::4]:7000",
    ]);
    let (values, validators, _) = generate_ceremony_values(&cfg).unwrap();
    let nodes = build_validator_nodes(&cfg, &validators).unwrap();
    assert_eq!(nodes.len(), 4);

    let mut peer_ids = Vec::new();
    for (i, (node_id, node)) in nodes.iter().enumerate() {
        assert_eq!(node_id, &format!("validator-{}", i + 1));
        assert_eq!(node["node_id"], node_id.as_str());
        let devnet = &node["devnet"];
        assert_eq!(devnet["role"], "validator");
        assert_eq!(
            devnet["proposer_address_hex"],
            validators[i].address_hex.as_str()
        );
        assert_eq!(devnet["distributed_signing"], true);
        // Its own seed, and only its own.
        let entries = devnet["validators"].as_array().unwrap();
        assert_eq!(entries.len(), 4);
        for (j, entry) in entries.iter().enumerate() {
            assert_eq!(
                entry["public_key_hex"],
                validators[j].public_key_hex.as_str()
            );
            if j == i {
                assert_eq!(
                    entry["commit_seed_hex"],
                    validators[i].commit_seed_hex.as_str()
                );
            } else {
                assert!(
                    entry.get("commit_seed_hex").is_none(),
                    "{node_id} holds validator-{}'s seed",
                    j + 1
                );
            }
        }
        let text = serde_json::to_string(node).unwrap();
        for (j, other) in validators.iter().enumerate() {
            assert_eq!(text.contains(&other.commit_seed_hex), j == i);
        }
        // The same genesis in every file.
        assert_eq!(node["genesis_accounts"], nodes[0].1["genesis_accounts"]);
        assert_eq!(node["chain_id_hex"], nodes[0].1["chain_id_hex"]);
        // A validator serves no public API.
        assert_eq!(node["api_listen_addr"], "127.0.0.1:26657");
        // Its own identity: the PeerId the others dial it by.
        let salt: [u8; 32] = hex::decode(devnet["libp2p_seed_salt_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_ne!(devnet["libp2p_seed_salt_hex"], devnet["kem_seed_salt_hex"]);
        peer_ids.push(crate::p2p::deterministic_peer_id(node_id, Some(&salt)).to_string());
    }
    let unique: std::collections::HashSet<&String> = peer_ids.iter().collect();
    assert_eq!(unique.len(), 4);

    let hosts = [
        "/ip4/10.0.0.1",
        "/ip4/10.0.0.2",
        "/dns4/val3.example.org",
        "/ip6/2001:db8::4",
    ];
    let ports = [26656u16, 36656, 26656, 7000];
    for (i, (_, node)) in nodes.iter().enumerate() {
        assert_eq!(
            node["libp2p"]["validator_listen"],
            format!("0.0.0.0:{}", ports[i])
        );
        assert_eq!(
            node["libp2p"]["external_addrs"],
            serde_json::json!([
                format!("{}/udp/{}/quic-v1", hosts[i], ports[i]),
                format!("{}/tcp/{}", hosts[i], ports[i]),
            ])
        );
        let expected: Vec<String> = (0..4)
            .filter(|j| *j != i)
            .flat_map(|j| {
                [
                    format!("{}/udp/{}/quic-v1/p2p/{}", hosts[j], ports[j], peer_ids[j]),
                    format!("{}/tcp/{}/p2p/{}", hosts[j], ports[j], peer_ids[j]),
                ]
            })
            .collect();
        assert_eq!(
            node["libp2p"]["bootstrap_peers"],
            serde_json::json!(expected)
        );
        for addr in &expected {
            addr.parse::<pqc_p2p::Multiaddr>()
                .expect("a multiaddr libp2p can dial");
        }
        // A node.json the binary loads.
        let parsed: crate::node::NodeConfig =
            serde_json::from_value(node.clone()).expect("NodeConfig");
        assert_eq!(parsed.devnet.validators.len(), 4);
    }

    // The followers of the same ceremony read commits the same way.
    let sentry: serde_json::Value = serde_json::from_str(
        values["chainNode"]["sentry"]["config"]["nodeJson"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sentry["devnet"]["distributed_signing"], true);
}

#[test]
fn validator_nodes_need_one_good_address_each() {
    let cfg = per_validator_cfg(&["10.0.0.1", "10.0.0.2"]);
    let (_, validators, _) = generate_ceremony_values(&cfg).unwrap();
    let mut short = cfg.clone();
    short.validator_addresses.pop();
    assert!(build_validator_nodes(&short, &validators).is_err());
    for bad in ["", ":26656", "10.0.0.1:0", "10.0.0.1:port", "[2001:db8::1"] {
        let mut c = cfg.clone();
        c.validator_addresses[1] = bad.to_string();
        assert!(
            build_validator_nodes(&c, &validators).is_err(),
            "{bad:?} must be refused"
        );
    }
    // Without addresses the chart layout is unchanged: no flag on its nodes.
    let plain = per_validator_cfg(&[]);
    let mut plain = CeremonyConfig {
        validators: 2,
        ..plain
    };
    plain.validator_addresses.clear();
    let (values, _, _) = generate_ceremony_values(&plain).unwrap();
    let sentry: serde_json::Value = serde_json::from_str(
        values["chainNode"]["sentry"]["config"]["nodeJson"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(sentry["devnet"].get("distributed_signing").is_none());
}

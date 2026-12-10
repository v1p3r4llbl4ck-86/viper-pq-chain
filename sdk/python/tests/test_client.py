"""Tests for viper_pqchain.client.

The bodies are the ones `pqcd` v0.4.0 serves on viper-testnet-6, shortened.
"""

import base64
import io
import json
import urllib.error
from unittest.mock import patch

import pytest

from viper_pqchain import ViperClient, ViperError

A = "91f7f529924ba7bfae3322d20e6b37f16732a08bc8be9e097f68080721070a97"
H = "eddd1c9725d53e7bb5ab7e15879d06c7320eeac9f023ac0370da6f3a93cc2540"


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _client(body, status=200, capture=None):
    """A client whose next request answers `body` with `status`."""

    def fake(req, timeout=None):
        if capture is not None:
            capture.append(req)
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "err", {}, io.BytesIO(raw))
        return _Resp(raw)

    p = patch("urllib.request.urlopen", fake)
    p.start()
    return ViperClient("https://node.example/"), p


def _call(body, fn, status=200, capture=None):
    c, p = _client(body, status, capture)
    try:
        return fn(c)
    finally:
        p.stop()


def test_status():
    s = _call(
        {
            "base_fee": 100,
            "chain_id": "viper-testnet-6",
            "epoch_length_blocks": 60,
            "epoch_number": 64,
            "fork_digest": "5b9eed9f",
            "height": 3880,
            "node_id": "full-0",
            "state_root": "11" * 32,
            "syncing": False,
            "tip_hash": "22" * 32,
        },
        lambda c: c.get_status(),
    )
    assert (s.chain_id, s.fork_digest, s.height, s.syncing) == ("viper-testnet-6", "5b9eed9f", 3880, False)


def test_requests_carry_a_user_agent_and_the_right_path():
    seen = []
    _call({"records": []}, lambda c: c.get_archival_records(), capture=seen)
    assert seen[0].full_url == "https://node.example/v1/archival/records"
    assert seen[0].get_header("User-agent").startswith("viper-pqchain-python/")


def test_block():
    b = _call(
        {
            "block_hash": "33" * 32,
            "bytes_used": 19755,
            "height": 65,
            "prev_hash": "44" * 32,
            "proposer": "55" * 32,
            "state_root": "66" * 32,
            "timestamp": 1795999609,
            "tx_count": 1,
            "tx_hashes": [H],
            "tx_root": "77" * 32,
        },
        lambda c: c.get_block(65),
    )
    assert b.height == 65 and b.tx_hashes == [H] and b.bytes_used == 19755


def test_transaction_fee_is_an_int():
    t = _call(
        {
            "alg_id": "MlDsa65",
            "block_height": 65,
            "fee_tip": 0,
            "fee_venom": "91260",
            "nonce": 2,
            "op_payload": "a1",
            "op_type": "AttestationCreateLt",
            "sender": A,
            "signature": "00",
            "status": "finalized",
            "tx_hash": H,
        },
        lambda c: c.get_transaction(H),
    )
    assert t.fee == 91260 and t.op_type == "AttestationCreateLt"


def test_account_with_key_list():
    a = _call(
        {
            "address": A,
            "balance": "999999989988861",
            "key_list": [
                {"alg_id": 2, "allowed_tx_types": 7, "key_version": 1, "status": "active", "valid_from_height": 0},
                {"alg_id": 33, "allowed_tx_types": 7, "key_version": 2, "status": "pending", "valid_from_height": 70},
            ],
            "keys": 2,
            "nonce": 2,
        },
        lambda c: c.get_account("0x" + A.upper()),
    )
    assert a.balance == 999999989988861 and a.keys == 2
    assert [k.key_version for k in a.key_list] == [1, 2] and a.key_list[1].status == "pending"


def test_account_from_a_node_without_key_list():
    a = _call({"address": A, "balance": "5", "keys": 1, "nonce": 0}, lambda c: c.get_account(A))
    assert a.key_list == []


def test_long_term_attestation():
    a = _call(
        {
            "attestation_id": H,
            "attestation_type": 2,
            "issued_at_height": 65,
            "issuer": A,
            "long_term": {
                "cosig_alg_id": 33,
                "cosig_key_version": 2,
                "fingerprint": "ab" * 48,
                "fingerprint_alg": "sha3-384",
                "sig_alg_id": 2,
                "sig_key_version": 1,
            },
            "payload_hash": "88" * 32,
            "revoked_at_height": None,
            "schema_id": "00" * 32,
            "subject": A,
        },
        lambda c: c.get_attestation(H),
    )
    assert a.long_term is not None and a.long_term.fingerprint_alg == "sha3-384"
    assert a.long_term.cosig_alg_id == 33 and a.revoked_at_height is None


def test_account_attestations_are_summaries():
    items = _call(
        {
            "data": [
                {
                    "anchor_height": 65,
                    "attestation_id": H,
                    "attestation_type": 2,
                    "attester": A,
                    "content_hash": "41" * 32,
                    "metadata_hash": None,
                    "schema_id": "00" * 32,
                    "status": "active",
                    "subject": A,
                }
            ]
        },
        lambda c: c.get_account_attestations(A),
    )
    assert items[0].attester == A and items[0].anchor_height == 65 and items[0].status == "active"


def test_validators_and_detail():
    v = {
        "address": A,
        "consensus_alg_id": 2,
        "node_id": "validator-1",
        "peer_id_hex": None,
        "registered_height": 0,
        "self_bond": "0",
        "status": "active",
    }
    assert _call([v], lambda c: c.get_validators())[0].node_id == "validator-1"
    d = _call({"data": {**v, "consensus_pk_hex": "aa", "tombstoned": False}}, lambda c: c.get_validator(A))
    assert d.consensus_pk_hex == "aa" and d.self_bond == 0 and d.tombstoned is False


def test_algorithms():
    e = {"alg_id": 2, "lifecycle": "active", "pk_size": 1952, "sig_class": "standard", "sig_size": 3309, "spec_ref": "FIPS 204"}
    assert _call({"data": [e]}, lambda c: c.get_algorithms())[0].sig_size == 3309
    assert _call({"data": e}, lambda c: c.get_algorithm(2)).sig_class == "standard"


def test_fee_market_and_calculator():
    dim = {"base_fee": 100, "excess": 0, "limit": 0, "reserve_floor": 100, "target": 0, "update_fraction": 1}
    body = {
        "base_fee": 100,
        "block_gas_limit": 10000000,
        "burn_rate_bps": 0,
        "compute": dim,
        "contention": dim,
        "storage": dim,
        "witness": dim,
        "fee_params": {
            "base_fee": 100,
            "base_fee_dynamic": 0,
            "byte_fee": 1,
            "exec_fee_per_gas": 10,
            "sigverify_fee_v_a": 500,
            "sigverify_fee_v_b": 1000,
            "sigverify_fee_v_c": 58000,
        },
    }
    assert _call(body, lambda c: c.get_fee_market()).fee_params.sigverify_fee_v_c == 58000
    assert _call(body, lambda c: c.get_fee_calculator()).estimate(1000).total == 2100


def test_governance():
    p = {
        "proposal_id": H,
        "proposal_type": "AlgorithmLifecycle",
        "proposer": A,
        "voting_deadline": 100,
        "execute_after": 160,
        "status": "voting",
        "rationale_hash": "99" * 32,
        "vote_summary": {"yes": 1, "no": 0, "total": 1},
    }
    assert _call({"data": [p]}, lambda c: c.get_proposals())[0].vote_summary.yes == 1
    assert _call({"data": p}, lambda c: c.get_proposal(H)).status == "voting"
    v = _call(
        {"data": {"proposal_id": H, "voting_deadline": 100, "status": "voting", "votes": [{"voter": A, "vote": "yes"}]}},
        lambda c: c.get_proposal_votes(H),
    )
    assert v.votes[0].vote == "yes"


def test_archival_record():
    r = _call(
        {
            "epoch_number": 3,
            "epoch_root": "12" * 32,
            "signer_addresses": [A],
            "slh_signatures": ["ff"],
            "timestamp_anchors": [{"kind": 1, "external_hash": "34" * 32, "posted_at_height": 200}],
            "evidence_record_version": 1,
        },
        lambda c: c.get_archival_record(3),
    )
    assert r.timestamp_anchors[0].posted_at_height == 200


def test_submit_sends_cbor_base64():
    seen = []
    r = _call(
        {"data": {"tx_hash": H, "status": "pending", "min_fee_used": "4600"}},
        lambda c: c.submit_tx(b"\xa1\x01\x02"),
        capture=seen,
    )
    sent = json.loads(seen[0].data)
    assert sent == {"encoding": "cbor-base64", "tx_bytes": base64.b64encode(b"\xa1\x01\x02").decode()}
    assert r.tx_hash == H and r.min_fee_used == 4600


def test_structured_error():
    with pytest.raises(ViperError) as e:
        _call({"error": {"code": "FEE_TOO_LOW", "message": "fee below minimum"}}, lambda c: c.submit_tx(b"\x01"), status=400)
    assert e.value.status_code == 400 and e.value.code == "FEE_TOO_LOW" and "fee below minimum" in str(e.value)


def test_plain_error_and_non_json_error():
    with pytest.raises(ViperError) as e:
        _call({"error": "block not found"}, lambda c: c.get_block(9), status=404)
    assert e.value.status_code == 404 and e.value.code is None and "block not found" in str(e.value)
    with pytest.raises(ViperError) as e:
        _call(b"", lambda c: c.get_account(A), status=404)
    assert e.value.status_code == 404


def test_arguments_are_checked_before_any_request():
    c = ViperClient("https://node.example")
    for bad in (lambda: c.get_block(-1), lambda: c.get_block(True), lambda: c.get_transaction("eddd1c97"),
                lambda: c.get_account("zz"), lambda: c.get_algorithm(70000), lambda: c.submit_tx(b"")):
        with pytest.raises(ValueError):
            bad()


def test_non_http_url_is_refused():
    with pytest.raises(ViperError) as e:
        ViperClient("file:///etc").get_status()
    assert e.value.code == "INVALID_URL_SCHEME"


# -- lists (ADR-085) ---------------------------------------------------------

TX_ITEM = {
    "tx_hash": H,
    "block_height": 11702,
    "tx_index": 0,
    "sender": A,
    "msg_type": 259,
    "op_type": "AttestationCreateLt",
    "status": "finalized",
}


def _page(items, next_cursor=None):
    return {
        "data": items,
        "meta": {
            "pagination": {
                "limit": 2,
                "next_cursor": next_cursor,
                "has_more": next_cursor is not None,
            },
            "index": {"first_height": 1, "height": 11710},
        },
    }


def test_list_transactions_sends_filters_and_reads_the_page():
    reqs = []
    page = _call(
        _page([TX_ITEM], "c1-41"),
        lambda c: c.list_transactions(sender=A.upper(), height=11702, limit=2, cursor="c1-43"),
        capture=reqs,
    )
    url = reqs[0].full_url
    assert url.startswith("https://node.example/v1/txs?")
    for part in (f"sender={A}", "height=11702", "limit=2", "cursor=c1-43"):
        assert part in url
    assert "msg_type" not in url
    assert page.next_cursor == "c1-41"
    assert (page.limit, page.first_height, page.index_height) == (2, 1, 11710)
    tx = page.items[0]
    assert (tx.tx_hash, tx.block_height, tx.msg_type, tx.op_type) == (
        H,
        11702,
        259,
        "AttestationCreateLt",
    )


def test_list_without_arguments_has_no_query():
    reqs = []
    page = _call(_page([]), lambda c: c.list_transactions(), capture=reqs)
    assert reqs[0].full_url == "https://node.example/v1/txs"
    assert page.items == [] and page.next_cursor is None


def test_iter_transactions_follows_the_cursor_through_an_empty_page():
    # A page of a filtered list can be empty and still have a next page.
    pages = [_page([TX_ITEM], "c1-9"), _page([], "c1-4"), _page([TX_ITEM, TX_ITEM])]
    urls = []

    def fake(req, timeout=None):
        urls.append(req.full_url)
        return _Resp(json.dumps(pages[len(urls) - 1]).encode())

    with patch("urllib.request.urlopen", fake):
        got = list(ViperClient("https://node.example").iter_transactions(msg_type=259, limit=2))
    assert len(got) == 3
    assert "cursor" not in urls[0]
    assert "cursor=c1-9" in urls[1] and "cursor=c1-4" in urls[2]
    assert all("msg_type=259" in u and "limit=2" in u for u in urls)


def test_list_attestations():
    reqs = []
    item = {
        "attestation_id": H,
        "attester": A,
        "subject": A,
        "attestation_type": 1,
        "content_hash": H,
        "schema_id": H,
        "metadata_hash": None,
        "anchor_height": 77,
        "status": "active",
    }
    page = _call(
        _page([item]),
        lambda c: c.list_attestations(attester=A, status="active", attestation_type=1),
        capture=reqs,
    )
    assert "status=active" in reqs[0].full_url and f"attester={A}" in reqs[0].full_url
    assert page.items[0].anchor_height == 77 and page.next_cursor is None


def test_list_arguments_are_checked_before_the_request():
    for bad in (
        lambda c: c.list_transactions(limit=0),
        lambda c: c.list_transactions(limit=True),
        lambda c: c.list_transactions(sender="abc"),
        lambda c: c.list_attestations(status="expired"),
        lambda c: list(c.iter_transactions(cursor="c1-1")),
    ):
        reqs = []
        with pytest.raises((ViperError, ValueError)):
            _call(_page([]), bad, capture=reqs)
        assert reqs == []


def test_list_index_unavailable_is_a_503_with_its_code():
    body = {"error": {"code": "LIST_INDEX_UNAVAILABLE", "message": "run pqcd lists reindex"}}
    with pytest.raises(ViperError) as exc:
        _call(body, lambda c: c.list_transactions(), status=503)
    assert exc.value.status_code == 503
    assert exc.value.code == "LIST_INDEX_UNAVAILABLE"


def test_proof_anchor():
    a = _call(
        {
            "data": {
                "anchor_id": H,
                "claimer": A,
                "claim_type": 1,
                "claim_type_name": "ownership",
                "asset_id_hash": H,
                "proof_hash": H,
                "schema_id": None,
                "anchor_height": 10350,
            }
        },
        lambda c: c.get_proof_anchor(H),
    )
    assert (a.claim_type_name, a.anchor_height, a.schema_id) == ("ownership", 10350, None)


def test_governance_parameters_with_and_without_token_state():
    body = {
        "data": {
            "height": 11710,
            "rules_version": 4,
            "block_gas_limit": "30000000",
            "burn_rate_bps": 5000,
            "algorithms": [],
            "hashes": [{"hash_id": 1, "lifecycle": "active"}],
            "slashing_verifiers": [],
            "pending_upgrades": [],
            "last_changed_by": {"algorithm:2": H},
        }
    }
    p = _call(body, lambda c: c.get_governance_parameters())
    assert (p.rules_version, p.block_gas_limit, p.burn_rate_bps) == (4, 30000000, 5000)
    assert p.last_changed_by == {"algorithm:2": H}
    del body["data"]["block_gas_limit"], body["data"]["burn_rate_bps"]
    p = _call(body, lambda c: c.get_governance_parameters())
    assert p.block_gas_limit is None and p.burn_rate_bps is None

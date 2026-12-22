"""
HTTP client for the Viper PQ Chain node REST API (``pqcd`` v0.4.0).

Uses only ``urllib`` from the standard library.
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Any, Callable, Iterator, Optional, Union
from urllib.parse import urlencode
from urllib.request import Request

from .fee import FeeCalculator
from .types import (
    Account,
    AlgorithmEntry,
    ArchivalRecord,
    ArchivalRecordSummary,
    Attestation,
    AttestationSummary,
    Block,
    ChainStatus,
    FeeMarket,
    FeeMarketDimension,
    FeeParams,
    GovernanceParameters,
    KeyEntry,
    LongTermProfile,
    Page,
    ProofAnchor,
    ProposalSummary,
    ProposalVotes,
    SubmitTxResponse,
    TimestampAnchor,
    Transaction,
    TransactionSummary,
    Validator,
    ValidatorDetail,
    ViperError,
    VoteRecord,
    VoteSummary,
)
from .utils import normalize_hex32

SDK_VERSION = "0.5.0"

#: Sent on every request. The public API sits behind a CDN that rejects the
#: default ``Python-urllib`` agent with HTTP 403.
_USER_AGENT = f"viper-pqchain-python/{SDK_VERSION}"


# ---------------------------------------------------------------------------
# Response parsers
# ---------------------------------------------------------------------------


def _parse_chain_status(d: dict[str, Any]) -> ChainStatus:
    return ChainStatus(
        node_id=d.get("node_id", ""),
        chain_id=d["chain_id"],
        fork_digest=d.get("fork_digest", ""),
        height=d["height"],
        tip_hash=d["tip_hash"],
        state_root=d["state_root"],
        syncing=bool(d.get("syncing", False)),
        base_fee=int(d.get("base_fee", 0)),
        epoch_number=int(d.get("epoch_number", 0)),
        epoch_length_blocks=int(d.get("epoch_length_blocks", 0)),
    )


def _parse_block(d: dict[str, Any]) -> Block:
    return Block(
        height=d["height"],
        block_hash=d["block_hash"],
        prev_hash=d["prev_hash"],
        state_root=d["state_root"],
        tx_root=d["tx_root"],
        proposer=d["proposer"],
        timestamp=d["timestamp"],
        tx_count=d["tx_count"],
        tx_hashes=list(d.get("tx_hashes", [])),
        bytes_used=int(d.get("bytes_used", 0)),
    )


def _parse_transaction(d: dict[str, Any]) -> Transaction:
    return Transaction(
        tx_hash=d["tx_hash"],
        block_height=d["block_height"],
        sender=d["sender"],
        op_type=d["op_type"],
        nonce=d["nonce"],
        fee=int(d["fee_venom"]),
        fee_tip=int(d.get("fee_tip", 0)),
        alg_id=d["alg_id"],
        signature=d.get("signature", ""),
        op_payload=d.get("op_payload", ""),
        status=d.get("status", ""),
    )


def _parse_account(d: dict[str, Any]) -> Account:
    return Account(
        address=d["address"],
        nonce=d["nonce"],
        balance=int(d["balance"]),
        keys=int(d.get("keys", 0)),
        key_list=[
            KeyEntry(
                alg_id=k["alg_id"],
                key_version=k["key_version"],
                valid_from_height=k["valid_from_height"],
                status=k["status"],
                allowed_tx_types=k["allowed_tx_types"],
            )
            for k in d.get("key_list", [])
        ],
    )


def _parse_attestation(d: dict[str, Any]) -> Attestation:
    lt = d.get("long_term")
    return Attestation(
        attestation_id=d["attestation_id"],
        issuer=d["issuer"],
        subject=d["subject"],
        schema_id=d["schema_id"],
        payload_hash=d["payload_hash"],
        issued_at_height=d["issued_at_height"],
        attestation_type=d["attestation_type"],
        revoked_at_height=d.get("revoked_at_height"),
        long_term=LongTermProfile(
            fingerprint=lt["fingerprint"],
            fingerprint_alg=lt["fingerprint_alg"],
            sig_alg_id=lt["sig_alg_id"],
            sig_key_version=lt["sig_key_version"],
            cosig_alg_id=lt["cosig_alg_id"],
            cosig_key_version=lt["cosig_key_version"],
        )
        if lt
        else None,
    )


def _parse_attestation_summary(d: dict[str, Any]) -> AttestationSummary:
    return AttestationSummary(
        attestation_id=d["attestation_id"],
        attestation_type=d["attestation_type"],
        attester=d["attester"],
        subject=d["subject"],
        schema_id=d["schema_id"],
        content_hash=d["content_hash"],
        anchor_height=d["anchor_height"],
        status=d["status"],
        metadata_hash=d.get("metadata_hash"),
    )


def _validator_fields(d: dict[str, Any]) -> dict[str, Any]:
    return dict(
        address=d["address"],
        node_id=d.get("node_id", ""),
        consensus_alg_id=d["consensus_alg_id"],
        status=d["status"],
        self_bond=int(d.get("self_bond", 0)),
        registered_height=d.get("registered_height", 0),
        peer_id_hex=d.get("peer_id_hex"),
    )


def _parse_validator(d: dict[str, Any]) -> Validator:
    return Validator(**_validator_fields(d))


def _parse_validator_detail(d: dict[str, Any]) -> ValidatorDetail:
    return ValidatorDetail(
        **_validator_fields(d),
        consensus_pk_hex=d.get("consensus_pk_hex", ""),
        tombstoned=bool(d.get("tombstoned", False)),
    )


def _parse_algorithm(d: dict[str, Any]) -> AlgorithmEntry:
    return AlgorithmEntry(
        alg_id=d["alg_id"],
        spec_ref=d["spec_ref"],
        pk_size=d["pk_size"],
        sig_size=d["sig_size"],
        lifecycle=d["lifecycle"],
        sig_class=d.get("sig_class"),
    )


def _parse_dimension(d: dict[str, Any]) -> FeeMarketDimension:
    return FeeMarketDimension(
        base_fee=d["base_fee"],
        limit=d["limit"],
        target=d["target"],
        excess=d["excess"],
        reserve_floor=d["reserve_floor"],
        update_fraction=d["update_fraction"],
    )


def _parse_fee_market(d: dict[str, Any]) -> FeeMarket:
    p = d["fee_params"]
    return FeeMarket(
        base_fee=d["base_fee"],
        block_gas_limit=d["block_gas_limit"],
        burn_rate_bps=d["burn_rate_bps"],
        compute=_parse_dimension(d["compute"]),
        storage=_parse_dimension(d["storage"]),
        witness=_parse_dimension(d["witness"]),
        contention=_parse_dimension(d["contention"]),
        fee_params=FeeParams(
            base_fee=p["base_fee"],
            base_fee_dynamic=p["base_fee_dynamic"],
            byte_fee=p["byte_fee"],
            exec_fee_per_gas=p["exec_fee_per_gas"],
            sigverify_fee_v_a=p["sigverify_fee_v_a"],
            sigverify_fee_v_b=p["sigverify_fee_v_b"],
            sigverify_fee_v_c=p["sigverify_fee_v_c"],
        ),
    )


def _parse_proposal(d: dict[str, Any]) -> ProposalSummary:
    v = d.get("vote_summary", {})
    return ProposalSummary(
        proposal_id=d["proposal_id"],
        proposal_type=d["proposal_type"],
        proposer=d["proposer"],
        voting_deadline=d["voting_deadline"],
        execute_after=d["execute_after"],
        status=d["status"],
        rationale_hash=d["rationale_hash"],
        vote_summary=VoteSummary(
            yes=v.get("yes", 0), no=v.get("no", 0), total=v.get("total", 0)
        ),
    )


def _parse_archival_summary(d: dict[str, Any]) -> ArchivalRecordSummary:
    return ArchivalRecordSummary(
        epoch_number=d["epoch_number"],
        epoch_root=d["epoch_root"],
        signer_addresses=list(d.get("signer_addresses", [])),
        slh_signatures_count=d.get("slh_signatures_count", 0),
        timestamp_anchors_count=d.get("timestamp_anchors_count", 0),
        evidence_record_version=d.get("evidence_record_version", 0),
    )


def _parse_archival_record(d: dict[str, Any]) -> ArchivalRecord:
    return ArchivalRecord(
        epoch_number=d["epoch_number"],
        epoch_root=d["epoch_root"],
        signer_addresses=list(d.get("signer_addresses", [])),
        slh_signatures=list(d.get("slh_signatures", [])),
        timestamp_anchors=[
            TimestampAnchor(
                kind=a["kind"],
                external_hash=a["external_hash"],
                posted_at_height=a["posted_at_height"],
            )
            for a in d.get("timestamp_anchors", [])
        ],
        evidence_record_version=d.get("evidence_record_version", 0),
    )


def _parse_transaction_summary(d: dict[str, Any]) -> TransactionSummary:
    return TransactionSummary(
        tx_hash=d["tx_hash"],
        block_height=d["block_height"],
        tx_index=d["tx_index"],
        sender=d["sender"],
        msg_type=d["msg_type"],
        op_type=d.get("op_type"),
        status=d.get("status", ""),
    )


def _parse_page(d: dict[str, Any], parse: Callable[[dict[str, Any]], Any]) -> Page[Any]:
    meta = d.get("meta", {})
    pagination = meta.get("pagination", {})
    index = meta.get("index", {})
    return Page(
        items=[parse(i) for i in d["data"]],
        next_cursor=pagination.get("next_cursor"),
        limit=pagination.get("limit", 0),
        first_height=index.get("first_height", 0),
        index_height=index.get("height", 0),
    )


def _parse_proof_anchor(d: dict[str, Any]) -> ProofAnchor:
    return ProofAnchor(
        anchor_id=d["anchor_id"],
        claimer=d["claimer"],
        claim_type=d["claim_type"],
        claim_type_name=d.get("claim_type_name"),
        asset_id_hash=d["asset_id_hash"],
        proof_hash=d["proof_hash"],
        schema_id=d.get("schema_id"),
        anchor_height=d["anchor_height"],
    )


def _parse_governance_parameters(d: dict[str, Any]) -> GovernanceParameters:
    gas_limit = d.get("block_gas_limit")
    return GovernanceParameters(
        height=d["height"],
        rules_version=d["rules_version"],
        algorithms=[_parse_algorithm(a) for a in d.get("algorithms", [])],
        hashes=d.get("hashes", []),
        slashing_verifiers=d.get("slashing_verifiers", []),
        pending_upgrades=d.get("pending_upgrades", []),
        last_changed_by=d.get("last_changed_by", {}),
        block_gas_limit=int(gas_limit) if gas_limit is not None else None,
        burn_rate_bps=d.get("burn_rate_bps"),
    )


def _list_query(limit: Optional[int], cursor: Optional[str], **filters: Any) -> str:
    params: dict[str, Any] = {k: v for k, v in filters.items() if v is not None}
    if limit is not None:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ViperError("limit must be a positive integer", code="INVALID_ARGUMENT")
        params["limit"] = limit
    if cursor is not None:
        params["cursor"] = cursor
    return f"?{urlencode(params)}" if params else ""


def _data(d: Any) -> Any:
    """Unwrap the ``{"data": ...}`` envelope some endpoints use."""
    return d["data"] if isinstance(d, dict) and "data" in d else d


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class ViperClient:
    """
    HTTP client for the Viper PQ Chain node API.

    :param base_url: Base URL of the node, e.g.
                     ``"https://pqchain.agwswebconsulting.it"`` (the public
                     test network) or ``"http://localhost:8080"``.
                     Trailing slashes are stripped.
    :param timeout: Request timeout in seconds. Default: 10.
    """

    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    # -- chain ---------------------------------------------------------------

    def get_status(self) -> ChainStatus:
        """Tip height, chain id, fork digest and sync state."""
        return _parse_chain_status(self._get("/v1/status"))

    def get_block(self, height: int) -> Block:
        """The block at ``height``."""
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise ValueError(f"height must be a non-negative int, got {height!r}")
        return _parse_block(self._get(f"/v1/blocks/{height}"))

    def get_latest_block(self) -> Block:
        """The block at the tip of the chain."""
        return self.get_block(self.get_status().height)

    def get_transaction(self, tx_hash: str) -> Transaction:
        """A transaction that is in a block, by its 32-byte hash."""
        tx_hash = normalize_hex32(tx_hash, "tx_hash")
        return _parse_transaction(self._get(f"/v1/txs/{tx_hash}"))

    def list_transactions(
        self,
        *,
        sender: Optional[str] = None,
        height: Optional[int] = None,
        msg_type: Optional[int] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Page[TransactionSummary]:
        """One page of finalized transactions, latest first
        (``GET /v1/txs``). Filters: ``sender``, ``height`` (one block),
        ``msg_type``. ``limit`` is at most 100 (default 50); pass the
        ``next_cursor`` of a page as ``cursor`` for the next one. A node
        whose list index is not built answers 503
        (``code == "LIST_INDEX_UNAVAILABLE"``)."""
        if sender is not None:
            sender = normalize_hex32(sender, "sender")
        query = _list_query(limit, cursor, sender=sender, height=height, msg_type=msg_type)
        return _parse_page(self._get(f"/v1/txs{query}"), _parse_transaction_summary)

    def iter_transactions(self, **filters: Any) -> Iterator[TransactionSummary]:
        """Every transaction :meth:`list_transactions` would page through,
        following the cursor. Takes the same filters and ``limit`` (the page
        size)."""
        return self._iterate(self.list_transactions, filters)

    def submit_tx(self, tx_bytes: Union[bytes, bytearray]) -> SubmitTxResponse:
        """
        Submit a signed transaction.

        :param tx_bytes: The signed transaction in its canonical CBOR encoding,
            as produced by :func:`viper_pqchain.sign_transaction` or
            ``pqcd wallet``.
        """
        if not isinstance(tx_bytes, (bytes, bytearray)) or not tx_bytes:
            raise ValueError("tx_bytes must be non-empty bytes")
        body = {
            "encoding": "cbor-base64",
            "tx_bytes": base64.b64encode(bytes(tx_bytes)).decode(),
        }
        d = _data(self._post("/v1/txs", body))
        return SubmitTxResponse(
            tx_hash=d["tx_hash"],
            status=d.get("status", ""),
            min_fee_used=int(d.get("min_fee_used", 0)),
        )

    # -- accounts and attestations ------------------------------------------

    def get_account(self, address: str) -> Account:
        """Nonce, balance and keys of an account. An address the chain has
        never seen answers 404 (:class:`ViperError`, ``status_code == 404``)."""
        address = normalize_hex32(address, "address")
        return _parse_account(self._get(f"/v1/accounts/{address}"))

    def get_account_attestations(self, address: str) -> list[AttestationSummary]:
        """Attestations issued by an account (summaries: the full record is
        :meth:`get_attestation`)."""
        address = normalize_hex32(address, "address")
        items = _data(self._get(f"/v1/accounts/{address}/attestations"))
        return [_parse_attestation_summary(a) for a in items]

    def list_attestations(
        self,
        *,
        attester: Optional[str] = None,
        subject: Optional[str] = None,
        attestation_type: Optional[int] = None,
        status: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Page[AttestationSummary]:
        """One page of attestations, latest first (``GET /v1/attestations``).
        Filters: ``attester``, ``subject``, ``attestation_type``, ``status``
        (``"active"`` or ``"revoked"``, as of the tip). Paging as in
        :meth:`list_transactions`."""
        if attester is not None:
            attester = normalize_hex32(attester, "attester")
        if subject is not None:
            subject = normalize_hex32(subject, "subject")
        if status is not None and status not in ("active", "revoked"):
            raise ViperError("status must be 'active' or 'revoked'", code="INVALID_ARGUMENT")
        query = _list_query(
            limit,
            cursor,
            attester=attester,
            subject=subject,
            attestation_type=attestation_type,
            status=status,
        )
        return _parse_page(self._get(f"/v1/attestations{query}"), _parse_attestation_summary)

    def iter_attestations(self, **filters: Any) -> Iterator[AttestationSummary]:
        """Every attestation :meth:`list_attestations` would page through."""
        return self._iterate(self.list_attestations, filters)

    def get_proof_anchor(self, anchor_id: str) -> ProofAnchor:
        """A proof anchor by id, the hash of its ``proof_anchor`` transaction
        (``GET /v1/anchors/{anchor_id}``)."""
        anchor_id = normalize_hex32(anchor_id, "anchor_id")
        return _parse_proof_anchor(_data(self._get(f"/v1/anchors/{anchor_id}")))

    def get_attestation(self, attestation_id: str) -> Attestation:
        """An attestation by id. Long-lived ones carry ``long_term``."""
        attestation_id = normalize_hex32(attestation_id, "attestation_id")
        return _parse_attestation(_data(self._get(f"/v1/attestations/{attestation_id}")))

    # -- validators and algorithms ------------------------------------------

    def get_validators(self) -> list[Validator]:
        return [_parse_validator(v) for v in _data(self._get("/v1/validators"))]

    def get_validator(self, address: str) -> ValidatorDetail:
        address = normalize_hex32(address, "address")
        return _parse_validator_detail(_data(self._get(f"/v1/validators/{address}")))

    def get_algorithms(self) -> list[AlgorithmEntry]:
        """The algorithm registry."""
        return [_parse_algorithm(a) for a in _data(self._get("/v1/algorithms"))]

    def get_algorithm(self, alg_id: int) -> AlgorithmEntry:
        if isinstance(alg_id, bool) or not isinstance(alg_id, int) or not 0 <= alg_id <= 0xFFFF:
            raise ValueError(f"alg_id must be an int in [0, 65535], got {alg_id!r}")
        return _parse_algorithm(_data(self._get(f"/v1/algorithms/{alg_id}")))

    # -- fees ----------------------------------------------------------------

    def get_fee_market(self) -> FeeMarket:
        return _parse_fee_market(self._get("/v1/fee-market"))

    def get_fee_calculator(self) -> FeeCalculator:
        """A :class:`FeeCalculator` on the node's current fee parameters.
        It is a snapshot: call again for fresh values."""
        return FeeCalculator(self.get_fee_market().fee_params)

    # -- governance ----------------------------------------------------------

    def get_proposals(self) -> list[ProposalSummary]:
        """Pending governance proposals."""
        return [_parse_proposal(p) for p in _data(self._get("/v1/governance/proposals"))]

    def get_governance_parameters(self) -> GovernanceParameters:
        """What governance can change, as it is at the tip
        (``GET /v1/governance/parameters``)."""
        return _parse_governance_parameters(_data(self._get("/v1/governance/parameters")))

    def get_proposal(self, proposal_id: str) -> ProposalSummary:
        proposal_id = normalize_hex32(proposal_id, "proposal_id")
        return _parse_proposal(_data(self._get(f"/v1/governance/proposals/{proposal_id}")))

    def get_proposal_votes(self, proposal_id: str) -> ProposalVotes:
        proposal_id = normalize_hex32(proposal_id, "proposal_id")
        d = _data(self._get(f"/v1/governance/proposals/{proposal_id}/votes"))
        return ProposalVotes(
            proposal_id=d["proposal_id"],
            voting_deadline=d["voting_deadline"],
            status=d["status"],
            votes=[VoteRecord(voter=v["voter"], vote=v["vote"]) for v in d.get("votes", [])],
        )

    # -- archival overlay ----------------------------------------------------

    def get_archival_records(self) -> list[ArchivalRecordSummary]:
        """Epoch records signed with SLH-DSA (empty until a signer registers)."""
        d = self._get("/v1/archival/records")
        return [_parse_archival_summary(r) for r in d.get("records", [])]

    def get_archival_record(self, epoch: int) -> ArchivalRecord:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError(f"epoch must be a non-negative int, got {epoch!r}")
        return _parse_archival_record(self._get(f"/v1/archival/records/{epoch}"))

    # -- HTTP ----------------------------------------------------------------

    @staticmethod
    def _iterate(fetch: Callable[..., Page[Any]], filters: dict[str, Any]) -> Iterator[Any]:
        if "cursor" in filters:
            raise ViperError("an iterator starts at the first page", code="INVALID_ARGUMENT")
        cursor: Optional[str] = None
        while True:
            page = fetch(cursor=cursor, **filters)
            yield from page.items
            cursor = page.next_cursor
            if cursor is None:
                return

    def _get(self, path: str) -> Any:
        url = f"{self._base_url}{path}"
        req = Request(
            url,
            headers={"Accept": "application/json", "User-Agent": _USER_AGENT},
            method="GET",
        )
        return self._execute(req, url)

    def _post(self, path: str, body: dict[str, Any]) -> Any:
        url = f"{self._base_url}{path}"
        req = Request(
            url,
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": _USER_AGENT,
            },
            method="POST",
        )
        return self._execute(req, url)

    def _execute(self, req: Request, url: str) -> Any:
        # urllib also opens file:// and ftp://: the client only ever talks to
        # a node over HTTP(S), so anything else is refused before the call.
        if not url.startswith(("http://", "https://")):
            raise ViperError(
                f"Refusing to open non-HTTP(S) URL: {url}",
                code="INVALID_URL_SCHEME",
            )
        try:
            # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected — scheme guard above restricts URL to http(s); base_url comes from operator config, no untrusted input reaches this call.
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                body = resp.read().decode()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode(errors="replace")
            code: Optional[str] = None
            message = body.strip()
            # The node answers errors as {"error": "text"} or
            # {"error": {"code": "...", "message": "..."}}.
            try:
                err = json.loads(body).get("error")
                if isinstance(err, dict):
                    code = err.get("code")
                    message = err.get("message", message)
                elif isinstance(err, str):
                    message = err
            except Exception:
                pass
            raise ViperError(
                f"HTTP {exc.code} from {url}: {message}",
                status_code=exc.code,
                code=code,
            ) from exc
        except urllib.error.URLError as exc:
            raise ViperError(f"Network error reaching {url}: {exc.reason}") from exc

        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise ViperError(f"Non-JSON response from {url}") from exc

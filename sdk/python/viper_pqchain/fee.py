"""
Minimum-fee estimate for Viper PQ Chain transactions.

Mirrors ``required_fee_breakdown`` in ``crates/pqc-tx/src/validate.rs``::

    fee = base + byte_fee × size + sigverify + exec_fee_per_gas × gas_limit

``base`` is the node's base fee (doubled for validator registration, validator
exit and governance proposals). ``sigverify`` depends on the class of the
signature algorithm, listed by ``GET /v1/algorithms`` as ``sig_class``; a
long-lived attestation pays the premium class once more for its SLH-DSA
co-signature.

The node is the authority: it answers ``POST /v1/txs`` with ``FEE_TOO_LOW``
when the fee is short, and a governance change to an algorithm's own minimum
fee is not visible here.
"""

from __future__ import annotations

from .types import FeeBreakdown, FeeEstimate, FeeParams

_SIG_CLASSES = ("reduced", "standard", "premium")


class FeeCalculator:
    """Fee estimate on a snapshot of the node's fee parameters
    (``ViperClient.get_fee_calculator()``)."""

    def __init__(self, params: FeeParams) -> None:
        self._p = params

    def estimate(
        self,
        tx_bytes: int,
        sig_class: str = "standard",
        gas_limit: int = 0,
        cosigned: bool = False,
        heavy_lane: bool = False,
    ) -> FeeEstimate:
        """
        :param tx_bytes: Size of the signed transaction in bytes.
        :param sig_class: ``"reduced"`` (ML-DSA-44), ``"standard"`` (ML-DSA-65,
            ML-DSA-87) or ``"premium"`` (SLH-DSA, and the composite
            ML-DSA-65 + ECDSA P-384 of rules version 5).
        :param gas_limit: The transaction's ``gas_limit``.
        :param cosigned: ``True`` for ``attestation_create_lt``.
        :param heavy_lane: ``True`` for validator registration, validator exit
            and governance proposals.
        """
        if sig_class not in _SIG_CLASSES:
            raise ValueError(f"sig_class must be one of {_SIG_CLASSES}, got {sig_class!r}")
        if tx_bytes < 0 or gas_limit < 0:
            raise ValueError("tx_bytes and gas_limit must be non-negative")
        p = self._p
        base = p.base_fee_dynamic if p.base_fee_dynamic > 0 else p.base_fee
        if heavy_lane:
            base *= 2
        sigverify = {
            "reduced": p.sigverify_fee_v_a,
            "standard": p.sigverify_fee_v_b,
            "premium": p.sigverify_fee_v_c,
        }[sig_class]
        if cosigned:
            sigverify += p.sigverify_fee_v_c
        breakdown = FeeBreakdown(
            base=base,
            bytes=p.byte_fee * tx_bytes,
            sigverify=sigverify,
            exec=p.exec_fee_per_gas * gas_limit,
        )
        return FeeEstimate(
            total=breakdown.base + breakdown.bytes + breakdown.sigverify + breakdown.exec,
            breakdown=breakdown,
        )

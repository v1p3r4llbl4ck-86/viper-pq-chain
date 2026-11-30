"""Tests for viper_pqchain.fee (formula of crates/pqc-tx/src/validate.rs)."""

import pytest

from viper_pqchain import FeeCalculator, FeeParams

# fee_params of viper-testnet-6 at genesis.
PARAMS = FeeParams(
    base_fee=100,
    base_fee_dynamic=0,
    byte_fee=1,
    exec_fee_per_gas=10,
    sigverify_fee_v_a=500,
    sigverify_fee_v_b=1000,
    sigverify_fee_v_c=58000,
)


def test_standard_signature():
    est = FeeCalculator(PARAMS).estimate(tx_bytes=3500, gas_limit=1000)
    assert est.breakdown.base == 100
    assert est.breakdown.bytes == 3500
    assert est.breakdown.sigverify == 1000
    assert est.breakdown.exec == 10_000
    assert est.total == 14_600


def test_signature_classes():
    calc = FeeCalculator(PARAMS)
    assert calc.estimate(0, sig_class="reduced").breakdown.sigverify == 500
    assert calc.estimate(0, sig_class="premium").breakdown.sigverify == 58_000


def test_long_term_attestation_pays_the_cosignature():
    est = FeeCalculator(PARAMS).estimate(20_000, cosigned=True)
    assert est.breakdown.sigverify == 1000 + 58_000


def test_heavy_lane_doubles_the_base_fee():
    assert FeeCalculator(PARAMS).estimate(0, heavy_lane=True).breakdown.base == 200


def test_dynamic_base_fee_takes_over_when_set():
    params = FeeParams(**{**PARAMS.__dict__, "base_fee_dynamic": 250})
    assert FeeCalculator(params).estimate(0).breakdown.base == 250


def test_rejects_unknown_class_and_negative_sizes():
    calc = FeeCalculator(PARAMS)
    with pytest.raises(ValueError):
        calc.estimate(10, sig_class="gold")
    with pytest.raises(ValueError):
        calc.estimate(-1)

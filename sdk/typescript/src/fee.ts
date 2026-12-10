/**
 * Minimum-fee estimate for Viper PQ Chain transactions.
 *
 * Mirrors `required_fee_breakdown` in `crates/pqc-tx/src/validate.rs`:
 *
 *   fee = base + byte_fee × size + sigverify + exec_fee_per_gas × gas_limit
 *
 * `base` is the node's base fee (doubled for validator registration,
 * validator exit and governance proposals). `sigverify` depends on the class
 * of the signature algorithm, listed by `GET /v1/algorithms` as `sig_class`;
 * a long-lived attestation pays the premium class once more for its SLH-DSA
 * co-signature.
 *
 * The node is the authority: it answers `POST /v1/txs` with `FEE_TOO_LOW`
 * when the fee is short, and a governance change to an algorithm's own
 * minimum fee is not visible here.
 */

import type { FeeEstimate, FeeParams, SigClass } from "./types.js";

export interface FeeEstimateOptions {
  /**
   * Class of the signature algorithm. Default: `"standard"` (ML-DSA-65).
   * The composite ML-DSA-65 + ECDSA P-384 of rules version 5 is `"premium"`.
   */
  sigClass?: SigClass;
  /** The transaction's `gas_limit`. Default: 0. */
  gasLimit?: number;
  /** `true` for `attestation_create_lt`. */
  cosigned?: boolean;
  /** `true` for validator registration, validator exit, governance proposals. */
  heavyLane?: boolean;
}

/** Fee estimate on a snapshot of the node's fee parameters. */
export class FeeCalculator {
  constructor(private readonly params: FeeParams) {}

  /** @param txBytes Size of the signed transaction in bytes. */
  estimate(txBytes: number, options: FeeEstimateOptions = {}): FeeEstimate {
    const { sigClass = "standard", gasLimit = 0, cosigned = false, heavyLane = false } = options;
    if (!Number.isInteger(txBytes) || txBytes < 0 || !Number.isInteger(gasLimit) || gasLimit < 0) {
      throw new Error("txBytes and gasLimit must be non-negative integers");
    }
    const p = this.params;
    const classFee: Record<SigClass, number> = {
      reduced: p.sigverifyFeeVA,
      standard: p.sigverifyFeeVB,
      premium: p.sigverifyFeeVC,
    };
    if (!(sigClass in classFee)) {
      throw new Error(`sigClass must be reduced, standard or premium, got "${sigClass}"`);
    }
    let base = BigInt(p.baseFeeDynamic > 0 ? p.baseFeeDynamic : p.baseFee);
    if (heavyLane) base *= 2n;
    let sigverify = BigInt(classFee[sigClass]);
    if (cosigned) sigverify += BigInt(p.sigverifyFeeVC);
    const breakdown = {
      base,
      bytes: BigInt(p.byteFee) * BigInt(txBytes),
      sigverify,
      exec: BigInt(p.execFeePerGas) * BigInt(gasLimit),
    };
    return {
      total: breakdown.base + breakdown.bytes + breakdown.sigverify + breakdown.exec,
      breakdown,
    };
  }
}

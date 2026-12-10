/**
 * Tests for ViperClient and FeeCalculator.
 *
 * The bodies are the ones `pqcd` v0.4.0 serves on viper-testnet-6, shortened.
 */

import {
  FeeCalculator,
  ViperClient,
  ViperError,
  bytesToBase64,
  normalizeHex32,
  parseVenom,
  type FeeParams,
} from "../index";

const A = "91f7f529924ba7bfae3322d20e6b37f16732a08bc8be9e097f68080721070a97";
const H = "eddd1c9725d53e7bb5ab7e15879d06c7320eeac9f023ac0370da6f3a93cc2540";

interface Call {
  url: string;
  init: RequestInit;
}

function client(body: unknown, status = 200, calls: Call[] = []): ViperClient {
  const fake = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const text = typeof body === "string" ? body : JSON.stringify(body);
    return { ok: status < 400, status, text: async () => text } as Response;
  }) as unknown as typeof fetch;
  return new ViperClient({ baseUrl: "https://node.example/", fetch: fake });
}

const PARAMS: FeeParams = {
  baseFee: 100,
  baseFeeDynamic: 0,
  byteFee: 1,
  execFeePerGas: 10,
  sigverifyFeeVA: 500,
  sigverifyFeeVB: 1000,
  sigverifyFeeVC: 58000,
};

describe("ViperClient", () => {
  test("status", async () => {
    const calls: Call[] = [];
    const s = await client(
      {
        base_fee: 100,
        chain_id: "viper-testnet-6",
        epoch_length_blocks: 60,
        epoch_number: 64,
        fork_digest: "5b9eed9f",
        height: 3880,
        node_id: "full-0",
        state_root: "11".repeat(32),
        syncing: false,
        tip_hash: "22".repeat(32),
      },
      200,
      calls
    ).getStatus();
    expect(s.chainId).toBe("viper-testnet-6");
    expect(s.forkDigest).toBe("5b9eed9f");
    expect(s.height).toBe(3880);
    expect(calls[0].url).toBe("https://node.example/v1/status");
  });

  test("block", async () => {
    const b = await client({
      block_hash: "33".repeat(32),
      bytes_used: 19755,
      height: 65,
      prev_hash: "44".repeat(32),
      proposer: "55".repeat(32),
      state_root: "66".repeat(32),
      timestamp: 1795999609,
      tx_count: 1,
      tx_hashes: [H],
      tx_root: "77".repeat(32),
    }).getBlock(65);
    expect(b.txHashes).toEqual([H]);
    expect(b.bytesUsed).toBe(19755);
  });

  test("transaction fee is a bigint", async () => {
    const t = await client({
      alg_id: "MlDsa65",
      block_height: 65,
      fee_tip: 0,
      fee_venom: "91260",
      nonce: 2,
      op_payload: "a1",
      op_type: "AttestationCreateLt",
      sender: A,
      signature: "00",
      status: "finalized",
      tx_hash: H,
    }).getTransaction(H);
    expect(t.fee).toBe(91260n);
    expect(t.opType).toBe("AttestationCreateLt");
  });

  test("account with key list; address is normalized", async () => {
    const calls: Call[] = [];
    const a = await client(
      {
        address: A,
        balance: "999999989988861",
        key_list: [
          { alg_id: 2, allowed_tx_types: 7, key_version: 1, status: "active", valid_from_height: 0 },
          { alg_id: 33, allowed_tx_types: 7, key_version: 2, status: "pending", valid_from_height: 70 },
        ],
        keys: 2,
        nonce: 2,
      },
      200,
      calls
    ).getAccount("0x" + A.toUpperCase());
    expect(a.balance).toBe(999999989988861n);
    expect(a.keyList.map((k) => k.keyVersion)).toEqual([1, 2]);
    expect(calls[0].url.endsWith(`/v1/accounts/${A}`)).toBe(true);
  });

  test("account from a node without key_list", async () => {
    const a = await client({ address: A, balance: "5", keys: 1, nonce: 0 }).getAccount(A);
    expect(a.keyList).toEqual([]);
  });

  test("long-lived attestation", async () => {
    const a = await client({
      attestation_id: H,
      attestation_type: 2,
      issued_at_height: 65,
      issuer: A,
      long_term: {
        cosig_alg_id: 33,
        cosig_key_version: 2,
        fingerprint: "ab".repeat(48),
        fingerprint_alg: "sha3-384",
        sig_alg_id: 2,
        sig_key_version: 1,
      },
      payload_hash: "88".repeat(32),
      revoked_at_height: null,
      schema_id: "00".repeat(32),
      subject: A,
    }).getAttestation(H);
    expect(a.longTerm?.fingerprintAlg).toBe("sha3-384");
    expect(a.longTerm?.cosigAlgId).toBe(33);
    expect(a.revokedAtHeight).toBeNull();
  });

  test("account attestations are summaries", async () => {
    const items = await client({
      data: [
        {
          anchor_height: 65,
          attestation_id: H,
          attestation_type: 2,
          attester: A,
          content_hash: "41".repeat(32),
          metadata_hash: null,
          schema_id: "00".repeat(32),
          status: "active",
          subject: A,
        },
      ],
    }).getAccountAttestations(A);
    expect(items[0].attester).toBe(A);
    expect(items[0].anchorHeight).toBe(65);
  });

  test("validators and detail", async () => {
    const v = {
      address: A,
      consensus_alg_id: 2,
      node_id: "validator-1",
      peer_id_hex: null,
      registered_height: 0,
      self_bond: "0",
      status: "active",
    };
    expect((await client([v]).getValidators())[0].nodeId).toBe("validator-1");
    const d = await client({ data: { ...v, consensus_pk_hex: "aa", tombstoned: false } }).getValidator(A);
    expect(d.consensusPkHex).toBe("aa");
    expect(d.selfBond).toBe(0n);
  });

  test("algorithms", async () => {
    const e = { alg_id: 2, lifecycle: "active", pk_size: 1952, sig_class: "standard", sig_size: 3309, spec_ref: "FIPS 204" };
    expect((await client({ data: [e] }).getAlgorithms())[0].sigSize).toBe(3309);
    expect((await client({ data: e }).getAlgorithm(2)).sigClass).toBe("standard");
  });

  test("fee market and calculator", async () => {
    const dim = { base_fee: 100, excess: 0, limit: 0, reserve_floor: 100, target: 0, update_fraction: 1 };
    const body = {
      base_fee: 100,
      block_gas_limit: 10000000,
      burn_rate_bps: 0,
      compute: dim,
      contention: dim,
      storage: dim,
      witness: dim,
      fee_params: {
        base_fee: 100,
        base_fee_dynamic: 0,
        byte_fee: 1,
        exec_fee_per_gas: 10,
        sigverify_fee_v_a: 500,
        sigverify_fee_v_b: 1000,
        sigverify_fee_v_c: 58000,
      },
    };
    expect((await client(body).getFeeMarket()).feeParams).toEqual(PARAMS);
    expect((await client(body).getFeeCalculator()).estimate(1000).total).toBe(2100n);
  });

  test("governance", async () => {
    const p = {
      proposal_id: H,
      proposal_type: "AlgorithmLifecycle",
      proposer: A,
      voting_deadline: 100,
      execute_after: 160,
      status: "voting",
      rationale_hash: "99".repeat(32),
      vote_summary: { yes: 1, no: 0, total: 1 },
    };
    expect((await client({ data: [p] }).getProposals())[0].voteSummary.yes).toBe(1);
    expect((await client({ data: p }).getProposal(H)).status).toBe("voting");
    const v = await client({
      data: { proposal_id: H, voting_deadline: 100, status: "voting", votes: [{ voter: A, vote: "yes" }] },
    }).getProposalVotes(H);
    expect(v.votes[0].vote).toBe("yes");
  });

  test("archival records", async () => {
    expect(await client({ records: [] }).getArchivalRecords()).toEqual([]);
    const r = await client({
      epoch_number: 3,
      epoch_root: "12".repeat(32),
      signer_addresses: [A],
      slh_signatures: ["ff"],
      timestamp_anchors: [{ kind: 1, external_hash: "34".repeat(32), posted_at_height: 200 }],
      evidence_record_version: 1,
    }).getArchivalRecord(3);
    expect(r.timestampAnchors[0].postedAtHeight).toBe(200);
  });

  test("submit sends cbor-base64", async () => {
    const calls: Call[] = [];
    const r = await client({ data: { tx_hash: H, status: "pending", min_fee_used: "4600" } }, 200, calls).submitTx(
      new Uint8Array([0xa1, 0x01, 0x02])
    );
    expect(JSON.parse(calls[0].init.body as string)).toEqual({ encoding: "cbor-base64", tx_bytes: "oQEC" });
    expect(r.minFeeUsed).toBe(4600n);
  });

  test("structured, plain and empty error bodies", async () => {
    await expect(
      client({ error: { code: "FEE_TOO_LOW", message: "fee below minimum" } }, 400).submitTx(new Uint8Array([1]))
    ).rejects.toMatchObject({ statusCode: 400, code: "FEE_TOO_LOW" });
    const plain = await client({ error: "block not found" }, 404).getBlock(9).catch((e) => e);
    expect(plain).toBeInstanceOf(ViperError);
    expect(plain.message).toContain("block not found");
    expect(plain.code).toBeUndefined();
    await expect(client("", 404).getAccount(A)).rejects.toMatchObject({ statusCode: 404 });
  });

  test("arguments are checked before any request", async () => {
    const calls: Call[] = [];
    const c = client({}, 200, calls);
    await expect(c.getBlock(-1)).rejects.toThrow();
    await expect(c.getBlock(1.5)).rejects.toThrow();
    await expect(c.getTransaction("eddd1c97")).rejects.toThrow();
    await expect(c.getAccount("zz")).rejects.toThrow();
    await expect(c.getAlgorithm(70000)).rejects.toThrow();
    await expect(c.submitTx(new Uint8Array())).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });

  test("non-HTTP base URL is refused", () => {
    expect(() => new ViperClient({ baseUrl: "file:///etc" })).toThrow(ViperError);
  });
});

describe("FeeCalculator", () => {
  const calc = new FeeCalculator(PARAMS);

  test("standard signature", () => {
    const e = calc.estimate(3500, { gasLimit: 1000 });
    expect(e.breakdown).toEqual({ base: 100n, bytes: 3500n, sigverify: 1000n, exec: 10000n });
    expect(e.total).toBe(14600n);
  });

  test("classes, co-signature, heavy lane, dynamic base fee", () => {
    expect(calc.estimate(0, { sigClass: "reduced" }).breakdown.sigverify).toBe(500n);
    expect(calc.estimate(0, { sigClass: "premium" }).breakdown.sigverify).toBe(58000n);
    expect(calc.estimate(0, { cosigned: true }).breakdown.sigverify).toBe(59000n);
    expect(calc.estimate(0, { heavyLane: true }).breakdown.base).toBe(200n);
    expect(new FeeCalculator({ ...PARAMS, baseFeeDynamic: 250 }).estimate(0).breakdown.base).toBe(250n);
  });

  test("rejects bad input", () => {
    expect(() => calc.estimate(-1)).toThrow();
    expect(() => calc.estimate(1, { sigClass: "gold" as never })).toThrow();
  });
});

describe("lists (ADR-085)", () => {
  const TX = {
    tx_hash: H,
    block_height: 11702,
    tx_index: 0,
    sender: A,
    msg_type: 259,
    op_type: "AttestationCreateLt",
    status: "finalized",
  };
  const page = (items: unknown[], next: string | null = null) => ({
    data: items,
    meta: {
      pagination: { limit: 2, next_cursor: next, has_more: next !== null },
      index: { first_height: 1, height: 11710 },
    },
  });

  test("listTransactions sends filters and reads the page", async () => {
    const calls: Call[] = [];
    const p = await client(page([TX], "c1-41"), 200, calls).listTransactions(
      { sender: A.toUpperCase(), height: 11702 },
      { limit: 2, cursor: "c1-43" }
    );
    expect(calls[0].url).toBe(
      `https://node.example/v1/txs?sender=${A}&height=11702&limit=2&cursor=c1-43`
    );
    expect(p.nextCursor).toBe("c1-41");
    expect([p.limit, p.firstHeight, p.indexHeight]).toEqual([2, 1, 11710]);
    expect(p.items[0]).toEqual({
      txHash: H,
      blockHeight: 11702,
      txIndex: 0,
      sender: A,
      msgType: 259,
      opType: "AttestationCreateLt",
      status: "finalized",
    });
  });

  test("a list without arguments has no query", async () => {
    const calls: Call[] = [];
    const p = await client(page([]), 200, calls).listTransactions();
    expect(calls[0].url).toBe("https://node.example/v1/txs");
    expect(p.items).toEqual([]);
    expect(p.nextCursor).toBeNull();
  });

  test("iterTransactions follows the cursor through an empty page", async () => {
    const pages = [page([TX], "c1-9"), page([], "c1-4"), page([TX, TX])];
    const urls: string[] = [];
    const fake = (async (url: string) => {
      urls.push(url);
      const text = JSON.stringify(pages[urls.length - 1]);
      return { ok: true, status: 200, text: async () => text } as Response;
    }) as unknown as typeof fetch;
    const c = new ViperClient({ baseUrl: "https://node.example", fetch: fake });
    const got = [];
    for await (const tx of c.iterTransactions({ msgType: 259 }, 2)) got.push(tx);
    expect(got).toHaveLength(3);
    expect(urls[0]).not.toContain("cursor");
    expect(urls[1]).toContain("cursor=c1-9");
    expect(urls[2]).toContain("cursor=c1-4");
    expect(urls.every((u) => u.includes("msg_type=259") && u.includes("limit=2"))).toBe(true);
  });

  test("listAttestations", async () => {
    const calls: Call[] = [];
    const item = {
      attestation_id: H,
      attester: A,
      subject: A,
      attestation_type: 1,
      content_hash: H,
      schema_id: H,
      metadata_hash: null,
      anchor_height: 77,
      status: "active",
    };
    const p = await client(page([item]), 200, calls).listAttestations({
      attester: A,
      attestationType: 1,
      status: "active",
    });
    expect(calls[0].url).toBe(
      `https://node.example/v1/attestations?attester=${A}&attestation_type=1&status=active`
    );
    expect(p.items[0].anchorHeight).toBe(77);
    const got = [];
    for await (const a of client(page([item, item])).iterAttestations()) got.push(a);
    expect(got).toHaveLength(2);
  });

  test("list arguments are checked before the request", async () => {
    const calls: Call[] = [];
    const c = client(page([]), 200, calls);
    await expect(c.listTransactions({}, { limit: 0 })).rejects.toThrow();
    await expect(c.listTransactions({ sender: "abc" })).rejects.toThrow();
    await expect(c.listTransactions({ height: -1 })).rejects.toThrow();
    await expect(c.listAttestations({ status: "expired" as never })).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });

  test("an unavailable list index is a 503 with its code", async () => {
    const body = { error: { code: "LIST_INDEX_UNAVAILABLE", message: "run pqcd lists reindex" } };
    await expect(client(body, 503).listTransactions()).rejects.toMatchObject({
      statusCode: 503,
      code: "LIST_INDEX_UNAVAILABLE",
    });
  });

  test("proof anchor", async () => {
    const a = await client({
      data: {
        anchor_id: H,
        claimer: A,
        claim_type: 1,
        claim_type_name: "ownership",
        asset_id_hash: H,
        proof_hash: H,
        schema_id: null,
        anchor_height: 10350,
      },
    }).getProofAnchor(H);
    expect([a.claimTypeName, a.anchorHeight, a.schemaId]).toEqual(["ownership", 10350, null]);
  });

  test("governance parameters with and without token state", async () => {
    const body = {
      height: 11710,
      rules_version: 4,
      algorithms: [],
      hashes: [{ hash_id: 1, lifecycle: "active" }],
      slashing_verifiers: [],
      pending_upgrades: [],
      last_changed_by: { "algorithm:2": H },
    };
    const shown = await client({
      data: { ...body, block_gas_limit: "30000000", burn_rate_bps: 5000 },
    }).getGovernanceParameters();
    expect([shown.rulesVersion, shown.blockGasLimit, shown.burnRateBps]).toEqual([4, 30000000n, 5000]);
    expect(shown.lastChangedBy).toEqual({ "algorithm:2": H });
    const hidden = await client({ data: body }).getGovernanceParameters();
    expect(hidden.blockGasLimit).toBeNull();
    expect(hidden.burnRateBps).toBeNull();
  });
});

describe("utils", () => {
  test("base64", () => {
    expect(bytesToBase64(new Uint8Array([]))).toBe("");
    expect(bytesToBase64(new Uint8Array([0x66]))).toBe("Zg==");
    expect(bytesToBase64(new Uint8Array([0x66, 0x6f]))).toBe("Zm8=");
    expect(bytesToBase64(new Uint8Array([0x66, 0x6f, 0x6f, 0xff]))).toBe("Zm9v/w==");
  });

  test("normalizeHex32 and parseVenom", () => {
    expect(normalizeHex32("0x" + "AB".repeat(32))).toBe("ab".repeat(32));
    expect(() => normalizeHex32("abcd")).toThrow();
    expect(parseVenom("999999989988861")).toBe(999999989988861n);
    expect(() => parseVenom("1.5")).toThrow();
  });
});

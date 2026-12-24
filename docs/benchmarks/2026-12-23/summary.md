# Benchmark results

## Machine

```text
date_utc: 2026-12-23T23:29:31Z
commit: ccc05314
rustc: rustc 1.97.1 (8bab26f4f 2026-07-14) (Red Hat 1.97.1-4.el9_9)
kernel: Linux 5.14.0-741.35.1.el9_9.x86_64
CPU(s):                                  8
Model name:                              AMD EPYC Processor (with IBPB)
Thread(s) per core:                      1
Core(s) per socket:                      8
Hypervisor vendor:                       KVM
Virtualization type:                     full
               total        used        free      shared  buff/cache   available
Mem:            23Gi       8.7Gi       7.8Gi       244Mi       7.3Gi        14Gi
cgroup memory.max: 10737418240
cgroup cpu.max: 400000 100000
nice: 15
load average at start: 4.25 5.17 5.38
```

## Micro-benchmarks (Criterion, one core)

| Benchmark | Median | 95 % CI of the median | p95 of samples |
|---|---|---|---|
| `block_throughput/build_next_block_1tx` | 284.8 µs | 279.4 µs – 300.0 µs | 411.5 µs |
| `block_throughput/empty_block` | 214.6 µs | 210.2 µs – 217.2 µs | 305.2 µs |
| `block_throughput/one_transfer_tx` | 298.2 µs | 287.9 µs – 312.1 µs | 558.7 µs |
| `block_throughput/sequential_blocks/10` | 3.61 ms | 3.51 ms – 3.77 ms | 5.60 ms |
| `block_throughput/sequential_blocks/100` | 39.22 ms | 37.33 ms – 41.19 ms | 65.24 ms |
| `block_throughput/sequential_blocks/50` | 17.93 ms | 17.38 ms – 18.86 ms | 29.69 ms |
| `block_throughput/state_clone_realistic_pk/100` | 14.0 µs | 13.7 µs – 14.5 µs | 26.4 µs |
| `block_throughput/state_clone_realistic_pk/1000` | 172.5 µs | 167.2 µs – 176.3 µs | 266.6 µs |
| `block_throughput/state_clone_realistic_pk/10000` | 6.99 ms | 6.80 ms – 7.22 ms | 12.13 ms |
| `block_throughput/state_root_account_count/1` | 254.5 µs | 249.0 µs – 262.0 µs | 346.8 µs |
| `block_throughput/state_root_account_count/10` | 362.0 µs | 349.8 µs – 371.2 µs | 581.4 µs |
| `block_throughput/state_root_account_count/100` | 1.51 ms | 1.46 ms – 1.60 ms | 2.75 ms |
| `block_throughput/state_root_account_count/10000` | 128.34 ms | 125.03 ms – 132.30 ms | 160.96 ms |
| `block_throughput/state_root_account_count/500` | 6.65 ms | 6.48 ms – 6.97 ms | 10.60 ms |
| `commit_material/ml_dsa_65_sign` | 2.07 ms | 2.00 ms – 2.13 ms | 3.46 ms |
| `commit_material/ml_dsa_65_verify` | 663.5 µs | 633.3 µs – 717.1 µs | 2.07 ms |
| `commit_verify/composite_quorum/16` | 21.78 ms | 19.78 ms – 25.61 ms | 32.26 ms |
| `commit_verify/composite_quorum/4` | 5.68 ms | 5.59 ms – 5.89 ms | 7.02 ms |
| `commit_verify/composite_quorum/64` | 83.05 ms | 81.32 ms – 88.17 ms | 130.80 ms |
| `composite_mldsa65_p384/sign` | 6.03 ms | 5.71 ms – 6.49 ms | 26.05 ms |
| `composite_mldsa65_p384/verify` | 2.01 ms | 1.89 ms – 2.14 ms | 4.37 ms |
| `light_client/verify_quorum/16` | 22.53 ms | 21.95 ms – 23.64 ms | 26.89 ms |
| `light_client/verify_quorum/4` | 5.83 ms | 5.67 ms – 6.09 ms | 7.00 ms |
| `ml_dsa_44/sign` | 466.1 µs | 438.9 µs – 479.8 µs | 749.1 µs |
| `ml_dsa_44/verify` | 380.4 µs | 375.8 µs – 403.3 µs | 569.7 µs |
| `ml_dsa_65/key_decode` | 339.5 µs | 328.2 µs – 353.3 µs | 540.8 µs |
| `ml_dsa_65/sign` | 1.09 ms | 1.06 ms – 1.12 ms | 2.13 ms |
| `ml_dsa_65/verify` | 635.6 µs | 601.6 µs – 663.8 µs | 1.36 ms |
| `ml_dsa_87/sign` | 6.76 ms | 6.45 ms – 7.00 ms | 10.94 ms |
| `ml_dsa_87/verify` | 945.7 µs | 921.2 µs – 990.4 µs | 1.55 ms |
| `shake256_32/1024` | 13.3 µs | 12.8 µs – 14.1 µs | 25.5 µs |
| `shake256_32/256` | 4.1 µs | 4.0 µs – 4.4 µs | 6.0 µs |
| `shake256_32/4096` | 48.1 µs | 45.9 µs – 49.5 µs | 67.0 µs |
| `shake256_32/64` | 3.0 µs | 2.8 µs – 3.1 µs | 5.9 µs |
| `slh_dsa_shake_192s/sign` | 13.22 s | 12.53 s – 14.42 s | 15.70 s |
| `slh_dsa_shake_192s/verify` | 8.42 ms | 8.05 ms – 8.72 ms | 15.83 ms |
| `state/root_and_witness/leaf_witness/1000` | 12.67 ms | 12.45 ms – 14.61 ms | 19.35 ms |
| `state/root_and_witness/leaf_witness/10000` | 114.40 ms | 111.41 ms – 119.82 ms | 134.00 ms |
| `state/root_and_witness/state_root/1000` | 12.61 ms | 12.16 ms – 13.29 ms | 15.67 ms |
| `state/root_and_witness/state_root/10000` | 120.82 ms | 117.84 ms – 123.89 ms | 133.20 ms |
| `state/root_and_witness/verify_witness/1000` | 67.3 µs | 65.4 µs – 71.3 µs | 88.3 µs |
| `state/root_and_witness/verify_witness/10000` | 85.8 µs | 81.4 µs – 88.9 µs | 103.4 µs |
| `tx_codec/decode_transfer` | 8.6 µs | 8.3 µs – 8.9 µs | 18.0 µs |
| `tx_codec/encode_transfer` | 1.4 µs | 1.3 µs – 1.4 µs | 1.9 µs |
| `tx_codec/signing_preimage` | 8.7 µs | 8.1 µs – 9.0 µs | 39.2 µs |
| `tx_codec/tx_hash` | 36.4 µs | 35.5 µs – 38.0 µs | 50.2 µs |

## Local network: 4 validators, block time 1000 ms

3 commit signatures per block (ML-DSA-65 + ECDSA P-384 (0x0030)), rules version 10, at most 262,144 bytes of transactions per block; 30 s per level. Idle block interval: median 1.45 s.

| Offered tx/s | Final / sent | Achieved tx/s | Submit→final median | p95 | max | Tx per block (median / max) | Tx bytes per block (max) | Block interval median | Mempool peak |
|---|---|---|---|---|---|---|---|---|---|
| 10 | 300 / 300 | 9.7 | 1.49 s | 2.70 s | 3.44 s | 16 / 29 | 99,557 | 1.61 s | 24 |
| 25 | 750 / 750 | 23.6 | 1.35 s | 2.06 s | 2.40 s | 40 / 50 | 171,650 | 1.59 s | 40 |
| 50 | 1500 / 1500 | 37.7 | 1.94 s | 24.62 s | 37.32 s | 76 / 76 | 260,908 | 1.88 s | 355 |
| 75 | 2250 / 2250 | 35.3 | 8.34 s | 49.04 s | 63.11 s | 76 / 76 | 260,908 | 2.07 s | 1247 |
| 100 | 2772 / 3000 | 30.1 | 34.63 s | 72.77 s | 78.57 s | 76 / 76 | 260,908 | 1.63 s | 2145 |

## Local network: 4 validators, block time 6000 ms

3 commit signatures per block (ML-DSA-65 + ECDSA P-384 (0x0030)), rules version 10, at most 262,144 bytes of transactions per block; 60 s per level. Idle block interval: median 6.41 s.

| Offered tx/s | Final / sent | Achieved tx/s | Submit→final median | p95 | max | Tx per block (median / max) | Tx bytes per block (max) | Block interval median | Mempool peak |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 120 / 120 | 1.9 | 3.86 s | 6.61 s | 7.09 s | 13 / 14 | 48,062 | 6.52 s | 12 |
| 5 | 300 / 300 | 4.5 | 4.02 s | 7.18 s | 8.61 s | 33 / 40 | 137,320 | 6.64 s | 43 |
| 10 | 600 / 600 | 9.3 | 4.07 s | 7.18 s | 8.36 s | 67 / 75 | 257,475 | 6.73 s | 67 |
| 15 | 900 / 900 | 10.5 | 5.95 s | 61.61 s | 77.73 s | 76 / 76 | 260,908 | 6.78 s | 280 |
| 20 | 1200 / 1200 | 11.0 | 6.55 s | 80.87 s | 107.70 s | 76 / 76 | 260,908 | 6.66 s | 567 |

## Public test network (read-only)

Node: https://pqchain.agwswebconsulting.it, pqcd 0.36.0.

Blocks 32,479–37,478 (5,000 blocks, 3.4 days), chain viper-testnet-7, 4 active validators, quorum 3.

| Measure | Value |
|---|---|
| block interval median / p95 / max | 60.38 / 61.41 / 203.40 s |
| block interval min | 6.14 s |
| commit signatures per block (histogram) | 3: 5000 |
| commit signature bytes per block (median) | 10,215 B |
| blocks that needed a round above 0 | 24 |
| transactions in the window | 254 in 253 blocks |
| observed transactions per second | 0.0009 |
| proposal → final and visible on the API (median / max, 10 blocks) | 0.58 / 0.85 s |
| `pqcd light sync` from genesis, wall (median of 5) | 0.41 s |
| `pqcd light sync` from genesis, CPU of the process (median) | 0.25 s |
| `pqcd evidence verify` of a 376,980-byte file, wall (median of 5) | 0.054 s |
| probe: `pqcd wallet send` → final (median / p95 / max, 20 of 20) | 1.57 / 7.73 / 9.08 s |


# CLO-F: Frontier-Certified Fair Ordering for Cross-Shard Transactions

This repository contains the prototype and benchmark scripts for **CLO-F**, a frontier-certified protocol for fair cross-shard smart-contract execution. CLO-F studies the finalization-fairness problem in sharded blockchains: a transaction can be processed earlier at its source shard but execute later at the contract shard, allowing a competing same-contract transaction to front-run it.

CLO-F avoids a system-wide global ordering path. Instead, it uses transaction certificates and contract-relevant frontier certificates so that a destination contract shard can execute a transaction only when the certified same-contract prefix is safe.

> **Scope.** This is a controlled protocol-level localnet prototype for research evaluation. It is not a production blockchain client and does not reproduce the full production stacks of AHL, Haechi, Hyperledger Fabric, Tendermint, SGX, AWS, or cloud deployments.

## What is included

The repository implements a common localnet framework for four protocols:

| Protocol | Purpose | Finalization-fairness protection |
|---|---|---|
| `ahl` | vulnerable cross-shard baseline | no transaction certificate, no frontier certificate |
| `clofnf` | CLO-F ablation | transaction certificates only; no frontier certificate |
| `haechi` | conservative Haechi-style POEC baseline | global ordering path for protected order-sensitive calls |
| `clof` | proposed protocol | transaction certificates + frontier certificates + safe-prefix execution |

The benchmark suite contains two main experiments:

| Benchmark | Research question | Script |
|---|---|---|
| B1 security/ablation | Does CLO-F prevent cross-shard front-running, and are frontier certificates necessary? | `scripts/benchmark1.py` |
| B2 dependency latency | How does CLO-F compare with the conservative Haechi POEC baseline under dependency-heavy workloads? | `scripts/benchmark2.py` |

## Repository layout

```text
configs/
  local_2shards_4validators.json      # stable paper topology
cross_shard/
  client.py                           # transaction submission client
  node.py                             # validator runtime and protocol paths
  contracts/amm.py                    # order-sensitive AMM-style contract
  core/                               # blocks, transactions, configs, genesis
  crypto/                             # keys, signatures, certificates, hashing
  mempool/                            # local mempool and batch selection
  networking/                         # local WebSocket networking
  protocols/
    ahl.py                            # AHL-style baseline helpers
    haechi.py                         # Haechi/CrossLink ordering helpers
    formal.py                         # protocol specs, TC/FC validation metadata
scripts/
  benchmark1.py                       # B1 security + CLO-nF ablation
  benchmark2.py                       # B2 dependency workload benchmark
  run_all.py                          # benchmark matrix runner
  reanalyze_from_disk.py              # recompute metrics from durable logs
  audit_chain.py                      # inspect committed chain logs
  smoke_test.py                       # quick local sanity test
tests/
  test_*.py                           # unit and integration tests
```

## Requirements

The prototype uses Python and local processes. It has been tested on a single MSI laptop with an Intel Core i5-1235U CPU and 16 GB RAM for the paper experiments.

Install dependencies:

```bash
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

Run the test suite:

```bash
pytest -q
```

## Quick smoke run

Use a short run first to check that the localnet starts and shuts down correctly:

```bash
python scripts/benchmark1.py \
  --duration 30 \
  --seeds 42 \
  --limit-runs 4 \
  --out results_smoke_B1
```

A successful smoke run should produce an `aggregate_results.csv`, `aggregate_results.json`, and per-run chain logs under the output directory.

## Reproducing the paper benchmarks

The paper reports the stable **2 shards × 4 validators** localnet configuration. Each benchmark uses three seeds: `42,43,44`.

### B1: front-running security and ablation

```bash
python scripts/benchmark1.py \
  --duration 120 \
  --seeds 42,43,44 \
  --out results_B1_security_final
```

This benchmark runs:

- protocols: `ahl`, `clofnf`, `haechi`, `clof`
- attackers: `none`, `mild`, `aggressive`
- dependency mode: `independent`
- cross-shard mode: `mixed`
- contract count: `64`

Expected qualitative pattern:

- `ahl` and `clofnf` remain vulnerable under attack workloads.
- `haechi` and `clof` have zero observed successful attacks in the tested workloads under the stated adversary model.
- `clofnf` isolates the importance of frontier certificates: transaction certificates alone are not sufficient.

### B2: intra-shard and cross-shard latency under dependency workloads

```bash
python scripts/benchmark2.py \
  --duration 120 \
  --seeds 42,43,44 \
  --out results_B2_dependency_latency_final
```

This benchmark runs:

- protocols: `haechi`, `clof`
- attackers: `none`, `aggressive`
- dependency modes: `independent`, `mixed`, `clustered`, `shared`
- cross-shard mode: `mixed`
- contract count: `64`

Expected qualitative pattern:

- CLO-F reduces intra-shard latency relative to the conservative Haechi POEC baseline.
- CLO-F can be comparable to or slightly slower than Haechi on low-contention cross-shard cases because frontier validation has fixed cost.
- CLO-F has its strongest cross-shard latency advantage under dependency-heavy and shared hot-contract workloads.

## Output files

Each benchmark output directory contains:

```text
aggregate_results.csv                 # one summary row per run
aggregate_results.json                # JSON version of aggregate results
summary.json                          # run counts and success/failure summary
_generated_configs/                   # generated runtime configs per run
<run_id>/data/                        # per-node durable chain logs
```

Important columns in `aggregate_results.csv` include:

- `benchmark_protocol`
- `attacker`
- `dependency_mode`
- `seed`
- `submitted_txs`, `accepted_txs`, `committed_txs`
- `commit_ratio`
- `final_tps_wall_clock`
- `intra_shard_latency_seconds`
- `cross_shard_latency_seconds`
- `front_run_attempts`, `front_run_successes`, `front_run_rate`
- `tx_certified_blocks`, `frontier_certified_blocks`, `haechi_global_ordered_blocks`
- `consensus_ok`

## Reanalyzing chain logs

If a run completed but you want to recompute metrics from durable logs, use:

```bash
python scripts/reanalyze_from_disk.py --help
```

For manual inspection of committed blocks:

```bash
python scripts/audit_chain.py --help
```

## Experimental controls

The paper uses the same topology, workload generator, block interval, transport model, and measurement pipeline for all protocols.

Default bias controls:

- topology: `2shards_4validators`
- validator processes: `8`
- consensus: quorum commit with `f=1`, quorum size `3`
- logical victim offered rate: `20 tx/s`
- aggressive attacker workload: approximately `40 total tx/s`
- B1 mild attacker workload: approximately `27 total tx/s`
- block interval: `500 ms` for all protocols
- artificial Haechi ordering delay: `0 ms`
- artificial CLO-F frontier delay: `0 ms`
- network: local process-to-process loopback, no artificial WAN delay

Larger three-shard localnet runs were attempted during development but are not reported in the paper because the single-laptop testbed became unstable due to local resource saturation, thermal throttling, and operating-system scheduling noise. The reported evaluation therefore focuses on the stable two-shard configuration.

## Notes on the Haechi baseline

The implementation uses a **conservative Haechi POEC baseline**. Order-sensitive calls, including logical intra-shard calls, pass through the processing-ordering-execution path. This isolates the cost of the global-ordering path for protected transactions, but it may overestimate Haechi's intra-shard latency relative to an optimized implementation with a same-shard fast path.

## Limitations

This prototype is intended for controlled protocol comparison. It does not measure:

- production client confirmation latency;
- wide-area network effects;
- long-term storage growth;
- bandwidth overhead of certificates;
- production-grade compact prefix-completeness proofs;
- optimized implementations of all baselines.

The prototype models frontier completeness using the complete certificate set available to the contract-shard frontier builder. A production system would need compact range or empty proofs and a pruning policy for certificate/frontier state.

## Citation

If you use this artifact, please cite the paper associated with this repository:

```bibtex
@misc{clof2026,
  title  = {CLO-F: Frontier-Certified Fair Ordering for Cross-Shard Transactions},
  author = {Tran, Tuan-Dung and Nguyen, Nhat-Duong},
  year   = {2026},
  note   = {Prototype and benchmark artifact},
  url    = {https://github.com/MacQuy/CLO-F}
}
```

## License

No license file is currently included. Add a license before redistributing or reusing this code outside the project context.

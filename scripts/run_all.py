#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import csv
import itertools
import json
import shutil
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cross_shard.production_experiment import run_async  # noqa: E402

TOPOLOGY_CONFIGS = {
    # Main paper/laptop topology.  Keep benchmark results on this single
    # topology to avoid mixing validator/quorum assumptions across experiments.
    "2shards_4validators": ROOT / "configs" / "local_2shards_4validators.json",
}

# Stable offered-load profile for the real cross-shard path on laptop hardware.
# The value is the logical victim tx/s; attacker transactions are generated on
# top of this by the workload.
AUTO_TX_RATE_BY_TOPOLOGY = {
    "2shards_4validators": 20.0,
}

# Bias-controlled default: all protocols use the same proposer pacing.
# This avoids giving CLO-F a faster block interval than Haechi/AHL/CLO-nF.
DEFAULT_BLOCK_INTERVAL_MS = 500

PROTOCOL_INTERVAL_MS = {
    "ahl": DEFAULT_BLOCK_INTERVAL_MS,
    "haechi": DEFAULT_BLOCK_INTERVAL_MS,
    "clo": DEFAULT_BLOCK_INTERVAL_MS,
    "clofnf": DEFAULT_BLOCK_INTERVAL_MS,
    "clof": DEFAULT_BLOCK_INTERVAL_MS,
}

# No protocol receives an artificial default sleep/latency advantage or penalty.
# Haechi's latency comes from the implemented POEC/CrossLink ordering path;
# CLO-F's latency comes from its implemented frontier certificate path.
# Optional CLI overrides are retained for debugging only and are off by default.
PROTOCOL_OVERHEADS_MS = {
    "ahl": {},
    "clo": {},
    "clofnf": {},
    "haechi": {"haechi_ordering_cycle_ms": 0},
    "clof": {"clof_frontier_vote_ms": 0},
}

CSV_KEYS = [
    "ok", "run_id", "topology", "benchmark_protocol", "attacker", "dependency_mode", "contract_count", "seed",
    "formal_protocol_layer", "protected_ordering", "tx_certificate_enabled", "frontier_certificate_enabled",
    "tx_certified_blocks", "frontier_certified_blocks", "haechi_global_ordered_blocks",
    "protocol_overhead_latency_seconds", "cross_shard_receipted_blocks", "cross_shard_receipted_txs", "cross_shard_source_route_blocks", "cross_shard_source_routed_txs", "protocol_blocks_observed",
    "node_processes", "duration_seconds", "tx_rate_offered", "cross_shard_mode", "offered_total_tps",
    "submitted_txs", "accepted_txs", "committed_txs", "backlog_accepted_txs", "backlog_submitted_txs", "commit_ratio",
    "total_blocks", "final_tps_by_duration",
    "final_tps_wall_clock", "mean_latency_seconds", "intra_shard_latency_seconds", "cross_shard_latency_seconds",
    "intra_latency_seconds", "cross_latency_seconds", "intra_shard_tx_count", "cross_shard_tx_count", "unknown_route_tx_count",
    "front_run_attempts", "front_run_successes", "front_run_rate", "unique_contracts_committed", "consensus_ok", "out_dir", "data_dir", "error",
]


def split_csv(value: str, cast=str):
    return [cast(x.strip()) for x in str(value).split(",") if x.strip()]


def parse_tx_rate_spec(value: str) -> tuple[str, dict[str, float]]:
    """Parse --tx-rate.

    Supported forms:
      - auto: use the stable 2shards_4validators profile
      - 20: use one fixed logical tx/s
      - topology=20: explicit value for the fixed topology
    """
    text = str(value).strip()
    if not text or text.lower() == "auto":
        return "auto", {}
    if "=" not in text:
        return "fixed", {"*": float(text)}
    rates: dict[str, float] = {}
    for part in text.split(","):
        if not part.strip():
            continue
        if "=" not in part:
            raise ValueError(f"invalid --tx-rate entry '{part}'; expected topology=value")
        topology, rate = part.split("=", 1)
        rates[topology.strip()] = float(rate.strip())
    return "map", rates


def tx_rate_for_topology(spec: tuple[str, dict[str, float]], topology: str) -> float:
    mode, rates = spec
    if mode == "fixed":
        return float(rates["*"])
    if mode == "map":
        if topology not in rates:
            raise SystemExit(f"--tx-rate map does not contain topology '{topology}'")
        return float(rates[topology])
    if topology not in AUTO_TX_RATE_BY_TOPOLOGY:
        known = ", ".join(sorted(AUTO_TX_RATE_BY_TOPOLOGY))
        raise SystemExit(f"no auto tx-rate profile for topology '{topology}'. Known auto profiles: {known}")
    return float(AUTO_TX_RATE_BY_TOPOLOGY[topology])


def safe_name(value) -> str:
    return str(value).replace("/", "_").replace("\\", "_").replace(" ", "_").replace(".", "p")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_run_config(base_config: Path, out_dir: Path, run_id: str, protocol: str, args=None) -> Path:
    cfg = load_json(base_config)
    cfg["protocol"] = protocol
    cfg.setdefault("benchmark", {})["protocol"] = protocol
    default_interval = PROTOCOL_INTERVAL_MS.get(protocol, DEFAULT_BLOCK_INTERVAL_MS)
    same_interval = getattr(args, "same_block_interval_ms", None) if args is not None else None
    block_interval = int(float(same_interval)) if same_interval is not None else int(default_interval)
    cfg.setdefault("consensus", {})["block_interval_ms"] = block_interval
    cfg.setdefault("consensus", {})["effective_block_max_txs"] = int(cfg.get("consensus", {}).get("effective_block_max_txs", 32))
    overheads = dict(PROTOCOL_OVERHEADS_MS.get(protocol, {}))
    if args is not None:
        if protocol == "haechi" and getattr(args, "haechi_ordering_cycle_ms", None) is not None:
            overheads["haechi_ordering_cycle_ms"] = float(args.haechi_ordering_cycle_ms)
        if protocol == "clof" and getattr(args, "clof_frontier_vote_ms", None) is not None:
            overheads["clof_frontier_vote_ms"] = float(args.clof_frontier_vote_ms)
    cfg.setdefault("benchmark", {})["protocol_overheads"] = overheads
    cfg.setdefault("benchmark", {})["bias_controls"] = {
        "default_block_interval_ms": DEFAULT_BLOCK_INTERVAL_MS,
        "same_block_interval_ms": block_interval,
        "protocol_specific_intervals_enabled": False,
        "default_artificial_protocol_overheads_enabled": False,
        "haechi_ordering_cycle_ms_override": getattr(args, "haechi_ordering_cycle_ms", None) if args is not None else None,
        "clof_frontier_vote_ms_override": getattr(args, "clof_frontier_vote_ms", None) if args is not None else None,
    }
    gen_dir = out_dir / "_generated_configs"
    gen_dir.mkdir(parents=True, exist_ok=True)
    path = gen_dir / f"{run_id}.json"
    path.write_text(json.dumps(cfg, indent=2, sort_keys=True), encoding="utf-8")
    return path


def append_csv(path: Path, row: dict) -> None:
    new_file = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_KEYS, extrasaction="ignore")
        if new_file:
            writer.writeheader()
        writer.writerow({k: row.get(k, "") for k in CSV_KEYS})


def summarize_rows(rows: list[dict]) -> dict:
    ok_rows = [r for r in rows if r.get("ok") is True]
    failed_rows = [r for r in rows if r.get("ok") is not True]
    return {
        "total_runs": len(rows),
        "successful_runs": len(ok_rows),
        "failed_runs": len(failed_rows),
        "generated_at_unix": int(time.time()),
        "aggregate_csv": "aggregate_results.csv",
        "aggregate_json": "aggregate_results.json",
    }


async def run_matrix(args) -> None:
    out_root = Path(args.out)
    if args.clean:
        shutil.rmtree(out_root, ignore_errors=True)
    out_root.mkdir(parents=True, exist_ok=True)

    topologies = split_csv(args.topologies)
    contract_counts = split_csv(args.contract_counts, int)
    dependency_modes = split_csv(args.dependency_modes)
    protocols = split_csv(args.protocols)
    attackers = split_csv(args.attackers)
    seeds = split_csv(args.seeds, int)
    tx_rate_spec = parse_tx_rate_spec(args.tx_rate)

    combos = list(itertools.product(topologies, contract_counts, dependency_modes, protocols, attackers, seeds))
    if args.limit_runs is not None:
        combos = combos[: args.limit_runs]

    rows: list[dict] = []
    aggregate_csv = out_root / "aggregate_results.csv"
    aggregate_json = out_root / "aggregate_results.json"

    print(f"[run_all] total_runs={len(combos)} out={out_root}", flush=True)
    for i, (topology, contract_count, dependency_mode, protocol, attacker, seed) in enumerate(combos, start=1):
        tx_rate = tx_rate_for_topology(tx_rate_spec, topology)
        if topology not in TOPOLOGY_CONFIGS:
            raise SystemExit(f"unknown topology '{topology}'. Known: {', '.join(TOPOLOGY_CONFIGS)}")
        base_config = TOPOLOGY_CONFIGS[topology]
        run_id = "__".join([
            f"{i:04d}", safe_name(topology), f"c{contract_count}", safe_name(dependency_mode), safe_name(protocol), safe_name(attacker), f"seed{seed}", f"r{safe_name(tx_rate)}",
        ])
        run_out = out_root / run_id
        run_data = run_out / "data"
        config_path = write_run_config(base_config, out_root, run_id, protocol, args)
        print(f"[run_all] {i}/{len(combos)} {topology} contracts={contract_count} dep={dependency_mode} protocol={protocol} attacker={attacker} seed={seed} tx_rate={tx_rate}", flush=True)
        ns = SimpleNamespace(
            config=str(config_path),
            duration=float(args.duration),
            tx_rate=float(tx_rate),
            out=str(run_out),
            data_dir=str(run_data),
            sender=f"benchmark-client-seed{seed}",
            chain_id=f"cross-shard-{run_id}",
            cross_shard=True,
            cross_shard_mode=str(args.cross_shard_mode),
            startup_timeout=float(args.startup_timeout),
            settle_timeout=float(args.settle_timeout),
            clean=True,
            protocol=protocol,
            attacker=attacker,
            dependency_mode=dependency_mode,
            contract_count=int(contract_count),
            seed=int(seed),
        )
        try:
            summary = await run_async(ns)
            row = {
                "ok": True,
                "run_id": run_id,
                "topology": topology,
                "seed": seed,
                **summary,
            }
        except Exception as exc:
            row = {
                "ok": False,
                "run_id": run_id,
                "topology": topology,
                "benchmark_protocol": protocol,
                "attacker": attacker,
                "dependency_mode": dependency_mode,
                "contract_count": contract_count,
                "seed": seed,
                "duration_seconds": args.duration,
                "tx_rate_offered": tx_rate,
                "out_dir": str(run_out),
                "data_dir": str(run_data),
                "error": repr(exc),
            }
            (run_out / "ERROR.txt").parent.mkdir(parents=True, exist_ok=True)
            (run_out / "ERROR.txt").write_text(repr(exc), encoding="utf-8")
            print(f"[run_all] ERROR {run_id}: {exc!r}", flush=True)
        rows.append(row)
        append_csv(aggregate_csv, row)
        aggregate_json.write_text(json.dumps({"summary": summarize_rows(rows), "runs": rows}, indent=2), encoding="utf-8")
        # Give Windows a brief moment to release local WebSocket ports between
        # consecutive localnet runs. This does not affect measured per-run metrics.
        await asyncio.sleep(0.5)

    (out_root / "summary.json").write_text(json.dumps(summarize_rows(rows), indent=2), encoding="utf-8")
    print(json.dumps(summarize_rows(rows), indent=2), flush=True)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Run CLO-F localnet benchmark matrix on real multi-process validator nodes")
    p.add_argument("--duration", type=float, default=120.0)
    p.add_argument("--tx-rate", default="20", help="offered logical victim tx/s; default 20 is laptop-stable for 2shards_4validators. 'auto' is also accepted.")
    p.add_argument("--cross-shard-mode", default="mixed", choices=["cross", "intra", "mixed"], help="sender-shard placement for generated txs")
    p.add_argument("--topologies", default="2shards_4validators", help="fixed benchmark topology; keep default for paper runs")
    p.add_argument("--contract-counts", default="64")
    p.add_argument("--dependency-modes", default="independent")
    p.add_argument("--protocols", default="ahl,clofnf,haechi,clof")
    p.add_argument("--attackers", default="none,mild,aggressive")
    p.add_argument("--seeds", default="42,43,44")
    p.add_argument("--out", default="results_benchmark")
    p.add_argument("--startup-timeout", type=float, default=30.0)
    p.add_argument("--settle-timeout", type=float, default=180.0)
    p.add_argument("--limit-runs", type=int, default=None, help="debug only: run the first N matrix entries")
    p.add_argument("--clean", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--same-block-interval-ms", type=float, default=None, help="debug override only; defaults already use the same block interval for every protocol")
    p.add_argument("--haechi-ordering-cycle-ms", type=float, default=None, help="debug override only; default is 0 artificial overhead")
    p.add_argument("--clof-frontier-vote-ms", type=float, default=None, help="debug override only; default is 0 artificial overhead")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    asyncio.run(run_matrix(args))


if __name__ == "__main__":
    main()

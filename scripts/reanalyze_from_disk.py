#!/usr/bin/env python3
"""Repair benchmark metrics by reading persisted chain.jsonl files.

Use this on existing results folders if production_summary.json contains
`message too big` in representative_chains and zero protocol metrics.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cross_shard.core.config import all_nodes
from cross_shard.production_experiment import analyze_benchmark_chains, compute_representative_chain_metrics, get_representative_chains_from_disk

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
    "front_run_attempts", "front_run_successes", "front_run_rate", "unique_contracts_committed", "consensus_ok", "disk_consensus_ok", "out_dir", "data_dir", "error",
]


def read_chain(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def disk_consensus(cfg: dict, data_dir: Path) -> tuple[bool, dict]:
    details: dict[str, dict] = {}
    ok = True
    for shard in cfg.get("shards", []):
        shard_id = int(shard["shard_id"])
        rows = []
        for n in shard.get("nodes", []):
            node_id = n["node_id"]
            chain = read_chain(data_dir / node_id / "chain.jsonl")
            height = len(chain)
            latest_hash = chain[-1]["block_id"] if chain else None
            txs = sum(len(b.get("txs", [])) for b in chain)
            rows.append({"node_id": node_id, "height": height, "latest_hash": latest_hash, "committed_txs": txs})
        heights = {r["height"] for r in rows}
        hashes = {r["latest_hash"] for r in rows}
        shard_ok = len(heights) == 1 and len(hashes) == 1
        ok = ok and shard_ok
        details[str(shard_id)] = {
            "ok": shard_ok,
            "height": next(iter(heights)) if len(heights) == 1 else sorted(heights),
            "latest_hash": next(iter(hashes)) if len(hashes) == 1 else sorted(hashes, key=lambda x: "" if x is None else x),
            "committed_txs_per_node": {r["node_id"]: r["committed_txs"] for r in rows},
        }
    return ok, details


def write_summary_csv(run_dir: Path, summary: dict) -> None:
    keys = [
        "mode", "chain_id", "genesis_hash", "config", "benchmark_protocol", "attacker", "dependency_mode",
        "contract_count", "formal_protocol_layer", "protected_ordering", "tx_certificate_enabled",
        "frontier_certificate_enabled", "tx_certified_blocks", "frontier_certified_blocks",
        "protocol_blocks_observed", "cross_shard_receipted_blocks", "cross_shard_receipted_txs", "node_processes", "duration_seconds", "tx_rate_offered", "cross_shard_mode", "offered_total_tps",
        "submitted_txs", "accepted_txs", "committed_txs", "backlog_accepted_txs", "backlog_submitted_txs", "commit_ratio",
        "total_blocks", "final_tps_by_duration", "final_tps_wall_clock", "mean_latency_seconds",
        "intra_shard_latency_seconds", "cross_shard_latency_seconds", "intra_latency_seconds", "cross_latency_seconds",
        "intra_shard_tx_count", "cross_shard_tx_count", "unknown_route_tx_count",
        "front_run_attempts", "front_run_successes", "front_run_rate",
        "unique_contracts_committed", "consensus_ok", "disk_consensus_ok", "out_dir", "data_dir", "logs_dir",
    ]
    with (run_dir / "production_summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        w.writerow({k: summary.get(k, "") for k in keys})


def reanalyze_run(run_dir: Path) -> dict | None:
    summary_path = run_dir / "production_summary.json"
    if not summary_path.exists():
        return None
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    cfg_path = run_dir / "runtime_config.json"
    data_dir = Path(summary.get("data_dir") or run_dir / "data")
    if not data_dir.is_absolute():
        data_dir = run_dir / "data"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    nodes = all_nodes(cfg)
    chains = get_representative_chains_from_disk(nodes, data_dir)
    metrics = analyze_benchmark_chains(
        chains,
        summary.get("benchmark_protocol") or cfg.get("protocol"),
        summary.get("attacker", "none"),
        summary.get("dependency_mode", "independent"),
        int(summary.get("contract_count", 64)),
    )
    disk_ok, disk_details = disk_consensus(cfg, data_dir)
    chain_metrics = compute_representative_chain_metrics(chains)
    committed = int(chain_metrics["committed_txs"])
    blocks = int(chain_metrics["total_blocks"])
    summary.update(metrics)
    summary.update(chain_metrics)
    summary["committed_txs"] = committed
    submitted = int(float(summary.get("submitted_txs") or 0))
    accepted = int(float(summary.get("accepted_txs") or 0))
    duration_for_backlog = float(summary.get("duration_seconds") or 0.0)
    summary["offered_total_tps"] = submitted / max(0.001, duration_for_backlog)
    summary["backlog_accepted_txs"] = max(0, accepted - committed)
    summary["backlog_submitted_txs"] = max(0, submitted - committed)
    summary["commit_ratio"] = (committed / accepted) if accepted else 0.0
    summary["total_blocks"] = blocks
    duration = float(summary.get("duration_seconds") or 0.0)
    if duration > 0:
        summary["final_tps_by_duration"] = committed / duration
    summary["representative_chains"] = chains
    summary["disk_consensus_ok"] = disk_ok
    summary["disk_consensus_details"] = disk_details
    # Preserve original online consensus_ok, but correct it when the final disk
    # state proves all validators converged after the final status sample.
    if disk_ok:
        summary["consensus_ok"] = True
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_summary_csv(run_dir, summary)
    return summary


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("results", help="results root containing run directories")
    args = ap.parse_args(argv)
    root = Path(args.results)
    rows = []
    for run_dir in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("_")):
        summary = reanalyze_run(run_dir)
        if summary is None:
            continue
        row = {"ok": True, "run_id": run_dir.name, **summary}
        parts = run_dir.name.split("__")
        if len(parts) >= 7:
            row.setdefault("topology", parts[1])
            row.setdefault("seed", parts[-1].replace("seed", ""))
        rows.append(row)
        print(f"reanalyzed {run_dir.name}: attempts={summary.get('front_run_attempts')} txcert_blocks={summary.get('tx_certified_blocks')} frontier_blocks={summary.get('frontier_certified_blocks')} disk_consensus={summary.get('disk_consensus_ok')}")
    if rows:
        with (root / "aggregate_results_reanalyzed.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=CSV_KEYS, extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in CSV_KEYS})
        (root / "aggregate_results_reanalyzed.json").write_text(json.dumps({"runs": rows}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()

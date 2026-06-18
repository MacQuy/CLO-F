#!/usr/bin/env python3
"""Benchmark 1: Security + ablation for RQ1/RQ2.

Cross-platform Python wrapper around scripts/run_all.py.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.run_all import main as run_all_main  # noqa: E402


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Run Benchmark 1: Security + ablation")
    p.add_argument("--duration", default="120")
    p.add_argument("--seeds", default="42,43,44")
    p.add_argument("--out", default="results_B1_security")
    p.add_argument("--tx-rate", default="20", help="logical victim tx/s; default is laptop-stable for 2shards_4validators")
    p.add_argument("--cross-shard-mode", default="mixed", choices=["cross", "intra", "mixed"], help="sender-shard placement for generated txs")
    p.add_argument("--topology", default="2shards_4validators", help="fixed benchmark topology; default: 2shards_4validators")
    p.add_argument("--startup-timeout", default="30")
    p.add_argument("--settle-timeout", default="180")
    p.add_argument("--limit-runs", default=None)
    p.add_argument("--no-clean", action="store_true")
    return p.parse_args(argv)


def main(argv=None):
    a = parse_args(argv)
    run_args = [
        "--duration", str(a.duration),
        "--tx-rate", str(a.tx_rate),
        "--cross-shard-mode", str(a.cross_shard_mode),
        "--topologies", str(a.topology),
        "--contract-counts", "64",
        "--dependency-modes", "independent",
        "--protocols", "ahl,clofnf,haechi,clof",
        "--attackers", "none,mild,aggressive",
        "--seeds", str(a.seeds),
        "--out", str(a.out),
        "--startup-timeout", str(a.startup_timeout),
        "--settle-timeout", str(a.settle_timeout),
    ]
    if a.limit_runs is not None:
        run_args += ["--limit-runs", str(a.limit_runs)]
    if a.no_clean:
        run_args += ["--no-clean"]
    run_all_main(run_args)


if __name__ == "__main__":
    main()

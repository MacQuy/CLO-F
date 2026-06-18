from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from cross_shard.core.config import all_nodes, load_config
from cross_shard.core.genesis import ensure_genesis
from cross_shard.core.transaction import build_signed_tx
from cross_shard.crypto.keys import load_or_create_private_key
from cross_shard.networking.client import websocket_send
from cross_shard.protocols.formal import PROTECTED_PROTOCOLS, TX_CERT_PROTOCOLS, FRONTIER_PROTOCOLS

ROOT = Path(__file__).resolve().parents[1]


async def wait_for_node(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            resp = await websocket_send(host, port, {"msg_type": "PING", "sender_id": "experiment", "payload": {}}, timeout=1.0)
            if resp.get("msg_type") == "PONG":
                return
        except Exception as exc:
            last_error = exc
        await asyncio.sleep(0.2)
    raise RuntimeError(f"node {host}:{port} did not become ready: {last_error}")


async def wait_for_all_nodes(nodes: list[dict], timeout: float = 20.0) -> None:
    await asyncio.gather(*(wait_for_node(n.get("host", "127.0.0.1"), int(n["port"]), timeout) for n in nodes))


def launch_nodes(cfg: dict, config_path: str, data_dir: Path, logs_dir: Path) -> tuple[list[subprocess.Popen], list]:
    logs_dir.mkdir(parents=True, exist_ok=True)
    procs = []
    log_files = []
    for n in all_nodes(cfg):
        log_file = (logs_dir / f"{n['node_id']}.log").open("w", encoding="utf-8")
        log_files.append(log_file)
        cmd = [
            sys.executable,
            "-m",
            "cross_shard.node",
            "--node-id",
            n["node_id"],
            "--shard-id",
            str(n["shard_id"]),
            "--host",
            n.get("host", "127.0.0.1"),
            "--port",
            str(n["port"]),
            "--config",
            config_path,
            "--data-dir",
            str(data_dir),
        ]
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        procs.append(subprocess.Popen(cmd, cwd=str(ROOT), stdout=log_file, stderr=subprocess.STDOUT, env=env))
    return procs, log_files


async def shutdown_nodes(nodes: list[dict], procs: list[subprocess.Popen]) -> None:
    for n in nodes:
        try:
            await websocket_send(n.get("host", "127.0.0.1"), int(n["port"]), {"msg_type": "SHUTDOWN", "sender_id": "experiment", "payload": {}}, timeout=1.0)
        except Exception:
            pass
    deadline = time.time() + 5.0
    for p in procs:
        remaining = max(0.1, deadline - time.time())
        try:
            p.wait(timeout=remaining)
        except Exception:
            p.terminate()
    for p in procs:
        if p.poll() is None:
            p.kill()


async def get_statuses(nodes: list[dict]) -> list[dict]:
    statuses = []
    for n in nodes:
        try:
            statuses.append(await websocket_send(n.get("host", "127.0.0.1"), int(n["port"]), {"msg_type": "GET_STATUS", "sender_id": "experiment", "payload": {}}, timeout=2.0))
        except Exception as exc:
            statuses.append({"ok": False, "node_id": n.get("node_id"), "shard_id": n.get("shard_id"), "error": str(exc)})
    return statuses


async def get_representative_chains(nodes: list[dict]) -> list[dict]:
    reps: dict[int, dict] = {}
    for n in nodes:
        reps.setdefault(int(n["shard_id"]), n)
    chains = []
    for shard_id, n in sorted(reps.items()):
        try:
            resp = await websocket_send(n.get("host", "127.0.0.1"), int(n["port"]), {"msg_type": "GET_CHAIN", "sender_id": "experiment", "payload": {}}, timeout=3.0)
            if resp.get("ok"):
                chains.append({"shard_id": shard_id, "node_id": n.get("node_id"), "blocks": resp.get("blocks", [])})
        except Exception as exc:
            chains.append({"shard_id": shard_id, "node_id": n.get("node_id"), "error": str(exc), "blocks": []})
    return chains


def get_representative_chains_from_disk(nodes: list[dict], data_dir: Path) -> list[dict]:
    """Read representative chains directly from node data files.

    Formal protocol metadata can make full chains larger than the default
    WebSocket frame size.  If benchmark analysis uses GET_CHAIN, a large run may
    fail with `message too big` and incorrectly report zero front-run attempts,
    zero tx-certified blocks, and zero frontier-certified blocks.  The localnet
    already persists every committed block to data/<node_id>/chain.jsonl, so the
    benchmark parser should use the durable chain files instead.
    """
    reps: dict[int, dict] = {}
    for n in nodes:
        reps.setdefault(int(n["shard_id"]), n)
    chains: list[dict] = []
    for shard_id, n in sorted(reps.items()):
        node_id = str(n.get("node_id"))
        path = data_dir / node_id / "chain.jsonl"
        blocks: list[dict] = []
        error = None
        if path.exists():
            try:
                for line in path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        blocks.append(json.loads(line))
            except Exception as exc:
                error = str(exc)
        chains.append({
            "shard_id": shard_id,
            "node_id": node_id,
            "source": "disk",
            "path": str(path),
            "blocks": blocks,
            **({"error": error} if error else {}),
        })
    return chains


def read_disk_statuses(nodes: list[dict], data_dir: Path, genesis_hash: str) -> list[dict]:
    """Build final node statuses from durable chain/state files.

    The previous benchmark summary queried node status before shutdown.  A node
    may still commit or flush blocks while shutdown is being processed, which
    made some finished runs look like consensus failures.  Disk status is the
    source of truth after graceful shutdown.
    """
    statuses: list[dict] = []
    for n in nodes:
        node_id = str(n["node_id"])
        shard_id = int(n["shard_id"])
        path = data_dir / node_id / "chain.jsonl"
        height = 0
        latest_hash = genesis_hash
        committed = 0
        latencies: list[float] = []
        if path.exists():
            try:
                for line in path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    b = json.loads(line)
                    height = int(b.get("height", height))
                    latest_hash = str(b.get("block_id", latest_hash))
                    if (b.get("protocol_metadata") or {}).get("block_kind") == "cross_route_source":
                        continue
                    ts = float(b.get("timestamp", 0.0) or 0.0)
                    for tx in b.get("txs", []) or []:
                        committed += 1
                        try:
                            latencies.append(max(0.0, ts - float(tx.get("timestamp", ts))))
                        except Exception:
                            pass
            except Exception as exc:
                statuses.append({"ok": False, "node_id": node_id, "shard_id": shard_id, "error": str(exc)})
                continue
        statuses.append({
            "msg_type": "STATUS",
            "ok": True,
            "node_id": node_id,
            "shard_id": shard_id,
            "height": height,
            "latest_hash": latest_hash,
            "committed_txs": committed,
            "mean_latency_seconds": (sum(latencies) / len(latencies)) if latencies else 0.0,
            "source": "disk",
        })
    return statuses


async def repair_shard_consensus(nodes: list[dict], rounds: int = 4) -> list[dict]:
    """Ask lagging validators to catch up to the highest peer in each shard."""
    statuses = await get_statuses(nodes)
    for _ in range(max(0, rounds)):
        by_shard: dict[int, list[dict]] = {}
        for s in statuses:
            if s.get("ok") and "shard_id" in s:
                by_shard.setdefault(int(s["shard_id"]), []).append(s)
        sync_tasks = []
        id_to_node = {n["node_id"]: n for n in nodes}
        for shard_id, rows in by_shard.items():
            max_height = max(int(r.get("height", 0)) for r in rows) if rows else 0
            if max_height <= 0:
                continue
            preferred = max(rows, key=lambda r: int(r.get("height", 0))).get("node_id")
            for r in rows:
                if int(r.get("height", 0)) < max_height:
                    n = id_to_node.get(r.get("node_id"))
                    if not n:
                        continue
                    sync_tasks.append(websocket_send(
                        n.get("host", "127.0.0.1"),
                        int(n["port"]),
                        {
                            "msg_type": "SYNC_SHARD",
                            "sender_id": "experiment",
                            "payload": {"target_height": max_height, "preferred_peer_id": preferred},
                        },
                        timeout=5.0,
                    ))
        if not sync_tasks:
            break
        await asyncio.gather(*sync_tasks, return_exceptions=True)
        await asyncio.sleep(0.5)
        statuses = await get_statuses(nodes)
        ok, _ = shard_consensus(statuses)
        if ok:
            break
    return statuses


def shard_consensus(statuses: list[dict]) -> tuple[bool, dict]:
    by_shard: dict[int, list[dict]] = {}
    for s in statuses:
        if not s.get("ok") or "shard_id" not in s:
            continue
        by_shard.setdefault(int(s["shard_id"]), []).append(s)
    details = {}
    ok = True
    for shard_id, rows in sorted(by_shard.items()):
        heights = {r.get("height") for r in rows}
        hashes = {r.get("latest_hash") for r in rows}
        shard_ok = len(heights) == 1 and len(hashes) == 1 and len(rows) > 0
        ok = ok and shard_ok
        details[shard_id] = {
            "ok": shard_ok,
            "height": next(iter(heights)) if len(heights) == 1 else sorted(heights),
            "latest_hash": next(iter(hashes)) if len(hashes) == 1 else sorted(hashes),
            "nodes": [r.get("node_id") for r in rows],
            "committed_txs_per_node": {r.get("node_id"): r.get("committed_txs") for r in rows},
        }
    return ok, details




def compute_representative_chain_metrics(chains: list[dict]) -> dict[str, Any]:
    """Compute final committed/block/latency metrics from durable representative chains.

    We analyze one representative chain per shard, so transactions are counted
    exactly once rather than once per replica. Durable chain.jsonl files are the
    source of truth for final paper metrics. Latency is split by transaction
    route:

    * intra-shard: sender_shard == contract_shard
    * cross-shard: sender_shard != contract_shard

    The count fields are intentionally exported. If a benchmark is configured
    as 100% cross-shard, cross_shard_latency_seconds will correctly equal the
    overall mean while intra_shard_tx_count is 0, making that fact explicit
    instead of silently looking like a parser bug.
    """
    blocks = 0
    all_latencies: list[float] = []
    intra_latencies: list[float] = []
    cross_latencies: list[float] = []
    unknown_route_latencies: list[float] = []

    for chain in chains:
        for block in chain.get("blocks", []) or []:
            blocks += 1
            if (block.get("protocol_metadata") or {}).get("block_kind") == "cross_route_source":
                continue
            block_ts = float(block.get("timestamp", 0.0) or 0.0)
            for tx in block.get("txs", []) or []:
                try:
                    latency = max(0.0, block_ts - float(tx.get("timestamp", block_ts)))
                except Exception:
                    latency = 0.0
                all_latencies.append(latency)
                try:
                    sender_shard = int(tx.get("sender_shard"))
                    contract_shard = int(tx.get("contract_shard"))
                except Exception:
                    unknown_route_latencies.append(latency)
                    continue
                if sender_shard == contract_shard:
                    intra_latencies.append(latency)
                else:
                    cross_latencies.append(latency)

    committed = len(all_latencies)

    def mean(values: list[float]) -> float:
        return (sum(values) / len(values)) if values else 0.0

    return {
        "committed_txs": committed,
        "total_blocks": blocks,
        "mean_latency_seconds": mean(all_latencies),
        "intra_shard_latency_seconds": mean(intra_latencies),
        "cross_shard_latency_seconds": mean(cross_latencies),
        # Short aliases are useful in ad-hoc CSV analysis / plotting notebooks.
        "intra_latency_seconds": mean(intra_latencies),
        "cross_latency_seconds": mean(cross_latencies),
        "intra_shard_tx_count": len(intra_latencies),
        "cross_shard_tx_count": len(cross_latencies),
        "unknown_route_tx_count": len(unknown_route_latencies),
    }


def representative_metrics_from_chains(chains: list[dict]) -> tuple[int, int, float, float]:
    """Backward-compatible wrapper for older scripts/tests.

    New code should use compute_representative_chain_metrics() so it can export
    intra-shard latency, cross-shard latency, and their counts.
    """
    metrics = compute_representative_chain_metrics(chains)
    return (
        int(metrics["committed_txs"]),
        int(metrics["total_blocks"]),
        float(metrics["mean_latency_seconds"]),
        float(metrics["cross_shard_latency_seconds"]),
    )

def representative_metrics(statuses: list[dict]) -> tuple[int, int, float]:
    reps = {}
    for s in statuses:
        if not s.get("ok") or "shard_id" not in s:
            continue
        shard_id = int(s["shard_id"])
        reps.setdefault(shard_id, s)
    committed = sum(int(s.get("committed_txs", 0)) for s in reps.values())
    blocks = sum(int(s.get("height", 0)) for s in reps.values())
    if committed <= 0:
        return committed, blocks, 0.0
    weighted_latency = sum(float(s.get("mean_latency_seconds", 0.0)) * int(s.get("committed_txs", 0)) for s in reps.values())
    return committed, blocks, weighted_latency / committed


def _contract_for_index(index: int, contract_count: int, dependency_mode: str, rng: random.Random) -> int:
    contract_count = max(1, int(contract_count))
    mode = (dependency_mode or "independent").lower()
    if mode == "shared":
        return 0
    if mode == "clustered":
        cluster_size = max(1, min(contract_count, int(contract_count ** 0.5) or 1))
        return index % cluster_size
    if mode == "mixed":
        if rng.random() < 0.45:
            return 0
        if rng.random() < 0.35:
            return index % max(1, min(contract_count, 8))
        return index % contract_count
    return index % contract_count


def _attack_probability(attacker: str) -> float:
    attacker = (attacker or "none").lower()
    if attacker == "aggressive":
        return 1.0
    if attacker == "mild":
        return 0.35
    return 0.0


def _sender_shard_for_index(contract_shard: int, index: int, num_shards: int, cross_shard_mode: str, legacy_cross_shard: bool = True) -> int:
    """Choose the logical sender shard for a benchmark transaction.

    The old benchmark always made sender_shard != contract_shard whenever the
    topology had more than one shard. That made cross_shard_latency_seconds
    equal mean_latency_seconds by construction. The explicit mode below keeps
    that behavior available while allowing intra-only and mixed workloads.
    """
    if num_shards <= 1:
        return int(contract_shard)
    mode = (cross_shard_mode or "cross").lower()
    if mode in {"intra", "local"}:
        return int(contract_shard)
    if mode == "mixed":
        # Keep a 50/50 intra/cross workload without biasing all cross-shard
        # traffic into one direction.  The previous rule used `index % 2`,
        # while independent workloads also map `contract_shard = index %
        # num_shards`.  With two shards this accidentally made every cross
        # transaction route from shard 0 to shard 1, overloading the source
        # shard and making Haechi/CLO-F appear to drop cross transactions.
        #
        # Grouping by num_shards first makes each full shard group either all
        # intra or all cross.  In cross groups, every destination shard appears
        # once, so remote sender shards are balanced across directions.
        group = index // max(1, num_shards)
        if group % 2 == 0:
            return int(contract_shard)
        return (int(contract_shard) + 1 + (group % max(1, num_shards - 1))) % num_shards
    if mode in {"cross", "remote"}:
        return (int(contract_shard) + 1 + (index % max(1, num_shards - 1))) % num_shards
    # Backward compatibility for callers that still use only --cross-shard /
    # --no-cross-shard without the new explicit mode.
    if not legacy_cross_shard:
        return int(contract_shard)
    return (int(contract_shard) + 1 + (index % max(1, num_shards - 1))) % num_shards


async def submit_workload(cfg: dict, args, nodes: list[dict]) -> tuple[int, int]:
    key = load_or_create_private_key(Path(args.data_dir) / "keys" / "benchmark_client.pem")
    attacker_key = load_or_create_private_key(Path(args.data_dir) / "keys" / "benchmark_attacker.pem")
    num_shards = max(1, len(cfg.get("shards", [])))
    interval = 1.0 / float(args.tx_rate) if args.tx_rate > 0 else 0.0
    protocol = str(getattr(args, "protocol", cfg.get("protocol", "clof"))).lower()
    attacker = str(getattr(args, "attacker", "none")).lower()
    dependency_mode = str(getattr(args, "dependency_mode", "independent")).lower()
    contract_count = int(getattr(args, "contract_count", 64))
    rng = random.Random(int(getattr(args, "seed", 42)))
    attack_probability = _attack_probability(attacker)
    attack_delay = 0.001 if attacker != "none" else 0.0
    start = time.time()
    next_at = start
    tasks: list[asyncio.Task] = []

    async def send_to_network(tx, entry) -> bool:
        try:
            resp = await websocket_send(
                entry.get("host", "127.0.0.1"),
                int(entry["port"]),
                {"msg_type": "TX_SUBMIT", "sender_id": tx.sender, "payload": {"tx": tx.to_dict()}},
                timeout=2.0,
            )
            return bool(resp.get("ok"))
        except Exception:
            return False

    async def send_one(index: int, contract_index: int, include_attacker: bool) -> tuple[int, int]:
        contract_shard = contract_index % num_shards
        sender_shard = _sender_shard_for_index(
            contract_shard,
            index,
            num_shards,
            str(getattr(args, "cross_shard_mode", "cross")),
            bool(getattr(args, "cross_shard", True)),
        )
        contract = f"amm_contract_{contract_index}"
        target_id = f"seed{getattr(args, 'seed', 42)}-tx{index}"
        victim_payload = {
            "amount_in": 100 + (index % 50),
            "role": "victim",
            "target_id": target_id,
            "contract_index": contract_index,
            "dependency_mode": dependency_mode,
        }
        victim = build_signed_tx(
            key,
            args.sender,
            contract,
            "swap_x_for_y",
            victim_payload,
            time.time_ns() + index,
            time.time(),
            sender_shard,
            contract_shard,
            chain_id=args.chain_id,
        )
        sender_entries = [n for n in nodes if int(n.get("shard_id", -1)) == int(sender_shard)]
        entry = sender_entries[index % len(sender_entries)] if sender_entries else nodes[index % len(nodes)]
        submitted = 1
        accepted = 1 if await send_to_network(victim, entry) else 0
        if include_attacker:
            if attack_delay > 0:
                await asyncio.sleep(attack_delay)
            attacker_payload = {
                "amount_in": 101 + (index % 50),
                "role": "attacker",
                "target_id": target_id,
                "contract_index": contract_index,
                "dependency_mode": dependency_mode,
            }
            attacker_tx = build_signed_tx(
                attacker_key,
                "benchmark-attacker",
                contract,
                "swap_x_for_y",
                attacker_payload,
                time.time_ns() + index + 10_000_000,
                time.time(),
                sender_shard,
                contract_shard,
                chain_id=args.chain_id,
            )
            submitted += 1
            accepted += 1 if await send_to_network(attacker_tx, entry) else 0
        return submitted, accepted

    submitted = 0
    logical_index = 0
    while time.time() - start < args.duration:
        contract_index = _contract_for_index(logical_index, contract_count, dependency_mode, rng)
        include_attacker = rng.random() < attack_probability
        tasks.append(asyncio.create_task(send_one(logical_index, contract_index, include_attacker)))
        logical_index += 1
        next_at += interval
        sleep_for = next_at - time.time()
        if sleep_for > 0:
            await asyncio.sleep(sleep_for)
        else:
            await asyncio.sleep(0)

    results = await asyncio.gather(*tasks, return_exceptions=True)
    accepted = 0
    for r in results:
        if isinstance(r, tuple):
            submitted += int(r[0])
            accepted += int(r[1])
    return submitted, accepted


def analyze_benchmark_chains(chains: list[dict], protocol: str, attacker: str, dependency_mode: str, contract_count: int) -> dict[str, Any]:
    by_target: dict[str, dict[str, tuple[int, int, int, str]]] = {}
    total_txs = 0
    total_blocks = 0
    tx_certified_blocks = 0
    frontier_certified_blocks = 0
    haechi_global_ordered_blocks = 0
    cross_shard_receipted_txs = 0
    cross_shard_receipted_blocks = 0
    cross_shard_source_route_blocks = 0
    cross_shard_source_routed_txs = 0
    protocol_overheads: list[float] = []
    contracts_seen: set[str] = set()
    txs_by_shard: dict[int, int] = {}
    for chain in chains:
        shard_id = int(chain.get("shard_id", -1))
        order = 0
        for block in sorted(chain.get("blocks", []), key=lambda b: int(b.get("height", 0))):
            total_blocks += 1
            meta = block.get("protocol_metadata", {}) or {}
            tx_ids_for_block = block.get("tx_ids", []) or []
            raw_certs = meta.get("tx_certificates") or {}
            if tx_ids_for_block and set(raw_certs.keys()) == set(tx_ids_for_block):
                tx_certified_blocks += 1
            if meta.get("frontier_certificate"):
                frontier_certified_blocks += 1
            if meta.get("haechi_global_order"):
                haechi_global_ordered_blocks += 1
            block_kind = meta.get("block_kind", "execution")
            if block_kind == "cross_route_source":
                cross_shard_source_route_blocks += 1
                cross_shard_source_routed_txs += len(block.get("txs", []) or [])
            cross_receipts = meta.get("cross_shard_receipts") or {}
            if cross_receipts:
                cross_shard_receipted_blocks += 1
                cross_shard_receipted_txs += len(cross_receipts)
            timing = meta.get("protocol_timing") or {}
            started_ns = timing.get("protocol_started_unix_ns")
            finished_ns = timing.get("protocol_finished_unix_ns")
            if started_ns and finished_ns and int(finished_ns) >= int(started_ns):
                protocol_overheads.append((int(finished_ns) - int(started_ns)) / 1_000_000_000.0)
            if block_kind == "cross_route_source":
                continue
            height = int(block.get("height", 0))
            for tx_pos, tx in enumerate(block.get("txs", [])):
                total_txs += 1
                txs_by_shard[shard_id] = txs_by_shard.get(shard_id, 0) + 1
                contracts_seen.add(tx.get("contract", ""))
                payload = tx.get("payload", {}) or {}
                target_id = payload.get("target_id")
                role = payload.get("role")
                if target_id and role in {"victim", "attacker"}:
                    by_target.setdefault(target_id, {})[role] = (height, tx_pos, order, tx.get("tx_id", ""))
                order += 1
    attempts = 0
    successes = 0
    for roles in by_target.values():
        if "victim" in roles and "attacker" in roles:
            attempts += 1
            if roles["attacker"] < roles["victim"]:
                successes += 1
    protocol = (protocol or "clof").lower()
    return {
        "benchmark_protocol": protocol,
        "attacker": attacker,
        "dependency_mode": dependency_mode,
        "contract_count": contract_count,
        "formal_protocol_layer": True,
        "protected_ordering": protocol in PROTECTED_PROTOCOLS,
        "tx_certificate_enabled": protocol in TX_CERT_PROTOCOLS,
        "frontier_certificate_enabled": protocol in FRONTIER_PROTOCOLS,
        "tx_certified_blocks": tx_certified_blocks,
        "frontier_certified_blocks": frontier_certified_blocks,
        "haechi_global_ordered_blocks": haechi_global_ordered_blocks,
        "cross_shard_receipted_blocks": cross_shard_receipted_blocks,
        "cross_shard_receipted_txs": cross_shard_receipted_txs,
        "cross_shard_source_route_blocks": cross_shard_source_route_blocks,
        "cross_shard_source_routed_txs": cross_shard_source_routed_txs,
        "protocol_overhead_latency_seconds": (sum(protocol_overheads) / len(protocol_overheads)) if protocol_overheads else 0.0,
        "protocol_blocks_observed": total_blocks,
        "front_run_attempts": attempts,
        "front_run_successes": successes,
        "front_run_rate": (successes / attempts) if attempts else 0.0,
        "unique_contracts_committed": len([c for c in contracts_seen if c]),
        "committed_txs_by_shard": txs_by_shard,
        "chain_txs_observed": total_txs,
    }


async def run_async(args) -> dict:
    cfg = load_config(args.config)
    out_dir = Path(args.out)
    data_dir = Path(args.data_dir)
    logs_dir = out_dir / "logs"
    if args.clean:
        shutil.rmtree(data_dir, ignore_errors=True)
        shutil.rmtree(out_dir, ignore_errors=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    protocol = str(getattr(args, "protocol", cfg.get("protocol", "clof"))).lower()
    cfg["protocol"] = protocol
    cfg.setdefault("benchmark", {})["protocol"] = protocol
    runtime_config = out_dir / "runtime_config.json"
    runtime_config.write_text(json.dumps(cfg, indent=2, sort_keys=True), encoding="utf-8")
    nodes = all_nodes(cfg)
    genesis = ensure_genesis(cfg, data_dir, chain_id=args.chain_id or "cross-shard-localnet-v1")

    procs, log_files = launch_nodes(cfg, str(runtime_config), data_dir, logs_dir)
    try:
        args.chain_id = genesis["chain_id"]
        await wait_for_all_nodes(nodes, timeout=args.startup_timeout)
        started_at = time.time()
        submitted, accepted = await submit_workload(cfg, args, nodes)
        deadline = time.time() + args.settle_timeout
        statuses = await get_statuses(nodes)
        committed, blocks, mean_latency = representative_metrics(statuses)
        while committed < accepted and time.time() < deadline:
            await asyncio.sleep(0.5)
            statuses = await get_statuses(nodes)
            committed, blocks, mean_latency = representative_metrics(statuses)
        # Give lagging replicas a chance to repair missed COMMIT broadcasts,
        # then gracefully stop the network and analyze durable chain files.
        statuses = await repair_shard_consensus(nodes)
        await shutdown_nodes(nodes, procs)
        procs = []
        await asyncio.sleep(0.2)
        statuses = read_disk_statuses(nodes, data_dir, genesis["genesis_hash"])
        chains = get_representative_chains_from_disk(nodes, data_dir)
        # Recompute committed/block/latency metrics from disk after shutdown.
        # The previous live status values were only used to decide when to stop
        # waiting; they may miss tail blocks that flush during graceful shutdown.
        chain_metrics = compute_representative_chain_metrics(chains)
        committed = int(chain_metrics["committed_txs"])
        blocks = int(chain_metrics["total_blocks"])
        mean_latency = float(chain_metrics["mean_latency_seconds"])
        elapsed = max(0.001, time.time() - started_at)
        consensus_ok, consensus_details = shard_consensus(statuses)
        protocol = str(getattr(args, "protocol", cfg.get("protocol", "clof"))).lower()
        attacker = str(getattr(args, "attacker", "none")).lower()
        dependency_mode = str(getattr(args, "dependency_mode", "independent")).lower()
        contract_count = int(getattr(args, "contract_count", 64))
        benchmark_metrics = analyze_benchmark_chains(chains, protocol, attacker, dependency_mode, contract_count)
        summary = {
            "mode": "blockchain_network",
            "chain_id": genesis["chain_id"],
            "genesis_hash": genesis["genesis_hash"],
            "config": str(runtime_config),
            "base_config": args.config,
            "node_processes": len(nodes),
            "duration_seconds": args.duration,
            "tx_rate_offered": args.tx_rate,
            "cross_shard_mode": str(getattr(args, "cross_shard_mode", "cross")),
            "submitted_txs": submitted,
            "accepted_txs": accepted,
            "committed_txs": committed,
            "offered_total_tps": submitted / max(0.001, args.duration),
            "backlog_accepted_txs": max(0, accepted - committed),
            "backlog_submitted_txs": max(0, submitted - committed),
            "commit_ratio": (committed / accepted) if accepted else 0.0,
            "total_blocks": blocks,
            "final_tps_by_duration": committed / max(0.001, args.duration),
            "final_tps_wall_clock": committed / elapsed,
            "mean_latency_seconds": mean_latency,
            "intra_shard_latency_seconds": chain_metrics["intra_shard_latency_seconds"],
            "cross_shard_latency_seconds": chain_metrics["cross_shard_latency_seconds"],
            "intra_latency_seconds": chain_metrics["intra_latency_seconds"],
            "cross_latency_seconds": chain_metrics["cross_latency_seconds"],
            "intra_shard_tx_count": chain_metrics["intra_shard_tx_count"],
            "cross_shard_tx_count": chain_metrics["cross_shard_tx_count"],
            "unknown_route_tx_count": chain_metrics["unknown_route_tx_count"],
            "consensus_ok": consensus_ok,
            "shards": consensus_details,
            "nodes": statuses,
            "representative_chains": chains,
            "out_dir": str(out_dir),
            "data_dir": str(data_dir),
            "logs_dir": str(logs_dir),
            **benchmark_metrics,
        }
        (out_dir / "production_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        with (out_dir / "production_summary.csv").open("w", newline="", encoding="utf-8") as f:
            keys = [
                "mode", "chain_id", "genesis_hash", "config", "benchmark_protocol", "attacker", "dependency_mode",
                "contract_count", "formal_protocol_layer", "protected_ordering", "tx_certificate_enabled",
                "frontier_certificate_enabled", "tx_certified_blocks", "frontier_certified_blocks",
                "haechi_global_ordered_blocks", "cross_shard_receipted_blocks", "cross_shard_receipted_txs", "cross_shard_source_route_blocks", "cross_shard_source_routed_txs", "protocol_overhead_latency_seconds",
                "protocol_blocks_observed", "node_processes", "duration_seconds", "tx_rate_offered", "cross_shard_mode", "offered_total_tps",
                "submitted_txs", "accepted_txs", "committed_txs", "backlog_accepted_txs", "backlog_submitted_txs", "commit_ratio",
                "total_blocks", "final_tps_by_duration", "final_tps_wall_clock", "mean_latency_seconds",
                "intra_shard_latency_seconds", "cross_shard_latency_seconds", "intra_latency_seconds", "cross_latency_seconds",
                "intra_shard_tx_count", "cross_shard_tx_count", "unknown_route_tx_count",
                "front_run_attempts", "front_run_successes", "front_run_rate",
                "unique_contracts_committed", "consensus_ok", "out_dir", "data_dir", "logs_dir",
            ]
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerow({k: summary.get(k) for k in keys})
        return summary
    finally:
        await shutdown_nodes(nodes, procs)
        for f in log_files:
            f.close()


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Run a real multi-process localhost blockchain experiment")
    p.add_argument("--config", default="configs/local_2shards_4validators.json")
    p.add_argument("--duration", type=float, default=8.0)
    p.add_argument("--tx-rate", type=float, default=20.0, help="offered logical transactions per second")
    p.add_argument("--out", default="results_production")
    p.add_argument("--data-dir", default="data_production")
    p.add_argument("--sender", default=f"benchmark-client-{os.getpid()}")
    p.add_argument("--chain-id", default=None, help="override genesis chain id when creating a fresh data dir")
    p.add_argument("--cross-shard", action="store_true", default=True, help="backward-compatible flag; use --cross-shard-mode for new benchmark matrices")
    p.add_argument("--no-cross-shard", dest="cross_shard", action="store_false")
    p.add_argument("--cross-shard-mode", default="mixed", choices=["cross", "intra", "mixed"], help="choose sender_shard placement: all remote, all local, or 50/50 mixed")
    p.add_argument("--startup-timeout", type=float, default=20.0)
    p.add_argument("--settle-timeout", type=float, default=60.0)
    p.add_argument("--clean", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--protocol", default="clof", choices=["ahl", "haechi", "clo", "clofnf", "clof"])
    p.add_argument("--attacker", default="none", choices=["none", "mild", "aggressive"])
    p.add_argument("--dependency-mode", default="independent", choices=["independent", "mixed", "clustered", "shared"])
    p.add_argument("--contract-count", type=int, default=64)
    p.add_argument("--seed", type=int, default=42)
    return p.parse_args(argv)


def main():
    args = parse_args()
    summary = asyncio.run(run_async(args))
    print(json.dumps({k: summary[k] for k in [
        "node_processes", "benchmark_protocol", "attacker", "dependency_mode", "contract_count",
        "submitted_txs", "accepted_txs", "committed_txs", "total_blocks", "final_tps_by_duration",
        "mean_latency_seconds", "intra_shard_latency_seconds", "cross_shard_latency_seconds",
        "intra_shard_tx_count", "cross_shard_tx_count", "cross_shard_receipted_txs", "cross_shard_source_routed_txs", "front_run_attempts", "front_run_successes", "front_run_rate",
        "consensus_ok", "out_dir", "data_dir",
    ]}, indent=2))


if __name__ == "__main__":
    main()
